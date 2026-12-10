pragma Ada_2022;

with Ada.Characters.Handling;
with Ada.Command_Line;
with Ada.Environment_Variables;
with Ada.Exceptions;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Ada.Text_IO;           use Ada.Text_IO;
with SMTP;
with SMTP.Authentication;
with SMTP.Authentication.Login;
with SMTP.Authentication.Plain;
with SMTP.Base64;
with SMTP.Client;
with SMTP.Transport;

procedure Test_Mailtrap is

   use type SMTP.Reply_Code;
   use type SMTP.Secure_Connection;

   function Get_Env (Name, Default : String) return String is
   begin
      if Ada.Environment_Variables.Exists (Name) then
         declare
            Val : constant String := Ada.Environment_Variables.Value (Name);
         begin
            if Val'Length > 0 then
               return Val;
            end if;
         end;
      end if;
      return Default;
   end Get_Env;

   function Parse_Security (S : String) return SMTP.Secure_Connection is
      Lower : constant String := Ada.Characters.Handling.To_Lower (S);
   begin
      if Lower = "starttls" then
         return SMTP.STARTTLS;
      elsif Lower = "tls" then
         return SMTP.TLS;
      elsif Lower = "none" then
         return SMTP.No;
      else
         raise Constraint_Error with "Invalid MAILTRAP_SECURITY: " & S;
      end if;
   end Parse_Security;

   function Has_Capability (EHLO_Text, Cap : String) return Boolean is
      Upper_Text : constant String := Ada.Characters.Handling.To_Upper (EHLO_Text);
      Upper_Cap  : constant String := Ada.Characters.Handling.To_Upper (Cap);
      Pos        : Natural := Upper_Text'First;
      Idx        : Natural;
   begin
      while Pos <= Upper_Text'Last loop
         Idx := Ada.Strings.Fixed.Index (Upper_Text (Pos .. Upper_Text'Last), Upper_Cap);
         exit when Idx = 0;

         declare
            Before_OK : constant Boolean :=
              Idx = Upper_Text'First
              or else Upper_Text (Idx - 1) in ' ' | ASCII.LF | ASCII.CR | ASCII.HT;
            After_Pos : constant Natural := Idx + Upper_Cap'Length;
            After_OK  : constant Boolean :=
              After_Pos > Upper_Text'Last
              or else Upper_Text (After_Pos) in ' ' | ASCII.LF | ASCII.CR | ASCII.HT;
         begin
            if Before_OK and then After_OK then
               return True;
            end if;
         end;

         Pos := Idx + 1;
      end loop;
      return False;
   end Has_Capability;

   procedure Print_Usage is
   begin
      Put_Line ("Usage: test_mailtrap [--tls-check | --help]");
      Put_Line ("  (default)    Send 2 test emails (Plain + MIME attachment) to Mailtrap Sandbox.");
      Put_Line ("  --tls-check  Verify TCP, EHLO, STARTTLS/TLS, and OS CA cert chain (no login needed).");
      Put_Line ("");
      Put_Line ("Environment variables (see .env.mailtrap.example):");
      Put_Line ("  MAILTRAP_HOST, MAILTRAP_PORT, MAILTRAP_SECURITY, MAILTRAP_AUTH,");
      Put_Line ("  MAILTRAP_USER, MAILTRAP_PASS, MAILTRAP_FROM, MAILTRAP_TO, MAILTRAP_CA_FILE");
   end Print_Usage;

   procedure Run_TLS_Check
     (Host    : String;
      Port    : Natural;
      Sec     : SMTP.Secure_Connection;
      CA_File : String)
   is
      Server    : constant SMTP.Receiver :=
        SMTP.Client.Initialize
          (Server_Name        => Host,
           Port               => Port,
           Security           => Sec,
           CA_File            => CA_File,
           Verify_Certificate => True);
      Conn      : SMTP.Transport.Connection;
      Code      : SMTP.Reply_Code;
      Reason    : Unbounded_String;
      EHLO_Text : Unbounded_String;
   begin
      Put_Line ("Connecting to " & Host & ":" & Port'Image & " (" & Sec'Image & ")...");
      SMTP.Transport.Connect (Conn, Server);

      SMTP.Transport.Read_Reply (Conn, Code, Reason);
      Put_Line ("< " & SMTP.Image (Code) & " " & To_String (Reason));
      if Code /= SMTP.Service_Ready then
         SMTP.Transport.Close (Conn);
         raise SMTP.Server_Error with "Expected 220 greeting, got " & SMTP.Image (Code);
      end if;

      SMTP.Transport.Send_Line (Conn, "EHLO localhost");
      SMTP.Transport.Read_Reply (Conn, Code, Reason, EHLO_Text);
      if Code /= SMTP.Requested_Action_Ok then
         SMTP.Transport.Close (Conn);
         raise SMTP.Server_Error with "EHLO failed with " & SMTP.Image (Code);
      end if;

      if Sec = SMTP.STARTTLS then
         if not Has_Capability (To_String (EHLO_Text), "STARTTLS") then
            SMTP.Transport.Close (Conn);
            raise SMTP.Server_Error with "Server does not advertise STARTTLS";
         end if;

         Put_Line ("> STARTTLS");
         SMTP.Transport.Send_Line (Conn, "STARTTLS");
         SMTP.Transport.Read_Reply (Conn, Code, Reason);
         Put_Line ("< " & SMTP.Image (Code) & " " & To_String (Reason));
         if Code /= SMTP.Service_Ready then
            SMTP.Transport.Close (Conn);
            raise SMTP.Server_Error with "STARTTLS rejected with " & SMTP.Image (Code);
         end if;

         SMTP.Transport.Start_TLS (Conn, Server);
         Put_Line ("* SPARKTLS handshake & certificate verification succeeded.");

         SMTP.Transport.Send_Line (Conn, "EHLO localhost");
         SMTP.Transport.Read_Reply (Conn, Code, Reason, EHLO_Text);
         if Code /= SMTP.Requested_Action_Ok then
            SMTP.Transport.Close (Conn);
            raise SMTP.Server_Error with "Post-STARTTLS EHLO failed with " & SMTP.Image (Code);
         end if;
      elsif Sec = SMTP.TLS then
         Put_Line ("* Implicit SPARKTLS handshake & certificate verification succeeded.");
      end if;

      Put_Line ("* Post-handshake EHLO capabilities:");
      Put_Line (To_String (EHLO_Text));

      SMTP.Transport.Send_Line (Conn, "QUIT");
      SMTP.Transport.Read_Reply (Conn, Code, Reason);
      Put_Line ("< " & SMTP.Image (Code) & " " & To_String (Reason));
      SMTP.Transport.Close (Conn);
      Put_Line ("Mailtrap TLS check PASSED.");
   exception
      when others =>
         SMTP.Transport.Close (Conn);
         raise;
   end Run_TLS_Check;

   TLS_Check_Only : Boolean := False;

begin
   for I in 1 .. Ada.Command_Line.Argument_Count loop
      declare
         Arg : constant String := Ada.Command_Line.Argument (I);
      begin
         if Arg = "--tls-check" then
            TLS_Check_Only := True;
         elsif Arg = "--help" or else Arg = "-h" then
            Print_Usage;
            return;
         else
            Put_Line (Standard_Error, "Unknown option: " & Arg);
            Print_Usage;
            Ada.Command_Line.Set_Exit_Status (2);
            return;
         end if;
      end;
   end loop;

   declare
      Host      : constant String := Get_Env ("MAILTRAP_HOST", "sandbox.smtp.mailtrap.io");
      Port      : constant Natural := Natural'Value (Get_Env ("MAILTRAP_PORT", "2525"));
      Sec       : constant SMTP.Secure_Connection :=
        Parse_Security (Get_Env ("MAILTRAP_SECURITY", "starttls"));
      Auth_Mech : constant String :=
        Ada.Characters.Handling.To_Lower (Get_Env ("MAILTRAP_AUTH", "plain"));
      User      : constant String := Get_Env ("MAILTRAP_USER", "");
      Pass      : constant String := Get_Env ("MAILTRAP_PASS", "");
      From_Str  : constant String := Get_Env ("MAILTRAP_FROM", "Ada SMTP Client <sender@example.com>");
      To_Str    : constant String := Get_Env ("MAILTRAP_TO", "Mailtrap Inbox <recipient@example.com>");
      CA_File   : constant String := Get_Env ("MAILTRAP_CA_FILE", "");
   begin
      if TLS_Check_Only then
         Run_TLS_Check (Host, Port, Sec, CA_File);
         return;
      end if;

      if User'Length = 0
        or else Pass'Length = 0
        or else User = "your_mailtrap_username"
        or else Pass = "your_mailtrap_password"
      then
         Put_Line (Standard_Error, "Mailtrap credentials are not configured.");
         Put_Line (Standard_Error, "Copy .env.mailtrap.example to .env.mailtrap and set MAILTRAP_USER and MAILTRAP_PASS:");
         Put_Line (Standard_Error, "  cp .env.mailtrap.example .env.mailtrap");
         Put_Line (Standard_Error, "Or run TLS connectivity check without credentials:");
         Put_Line (Standard_Error, "  ./tests/run_mailtrap_test.sh --tls-check");
         Ada.Command_Line.Set_Exit_Status (2);
         return;
      end if;

      declare
         Plain_Cred : aliased constant SMTP.Authentication.Plain.Credential :=
           SMTP.Authentication.Plain.Initialize (User, Pass);
         Login_Cred : aliased constant SMTP.Authentication.Login.Credential :=
           SMTP.Authentication.Login.Initialize (User, Pass);
         Cred_Ptr   : access constant SMTP.Authentication.Credential'Class := null;
      begin
         if Auth_Mech = "plain" then
            Cred_Ptr := Plain_Cred'Access;
         elsif Auth_Mech = "login" then
            Cred_Ptr := Login_Cred'Access;
         else
            Put_Line (Standard_Error, "Unsupported MAILTRAP_AUTH: " & Auth_Mech);
            Ada.Command_Line.Set_Exit_Status (2);
            return;
         end if;

         declare
            Server : constant SMTP.Receiver :=
              SMTP.Client.Initialize
                (Server_Name        => Host,
                 Port               => Port,
                 Security           => Sec,
                 Credential         => Cred_Ptr,
                 CA_File            => CA_File,
                 Verify_Certificate => True);
            From_A : constant SMTP.E_Mail_Data := SMTP.Parse (From_Str);
            To_A   : constant SMTP.E_Mail_Data := SMTP.Parse (To_Str);
            CC_A   : constant SMTP.E_Mail_Data := SMTP.E_Mail ("CC Test", "cc@example.com");
            BCC_A  : constant SMTP.E_Mail_Data := SMTP.E_Mail ("BCC Test", "bcc@example.com");
            Status : SMTP.Status;
         begin
            Put_Line ("[1/2] Sending plain-text + dot-stuffed test email via Mailtrap...");
            SMTP.Client.Send
              (Server  => Server,
               From    => From_A,
               To      => To_A,
               Subject => "[SPARKTLS Test] Plain + Dot-Stuffing",
               Message =>
                 "Hello from the Ada 2022 + SPARKTLS SMTP Client!" & ASCII.LF &
                 ".this-line-started-with-a-dot" & ASCII.LF &
                 "..and-two-dots" & ASCII.LF &
                 "Encrypted via SPARKTLS (TLS 1.3 / TLS 1.2).",
               Status  => Status,
               CC      => [1 => CC_A],
               BCC     => [1 => BCC_A]);

            if not SMTP.Is_Ok (Status) then
               Put_Line
                 (Standard_Error,
                  "Plain email failed (" & SMTP.Image (SMTP.Status_Code (Status)) & "): " &
                  SMTP.Status_Message (Status));
               Ada.Command_Line.Set_Exit_Status (1);
               return;
            end if;
            Put_Line ("  OK: " & SMTP.Status_Message (Status));

            Put_Line ("[2/2] Sending MIME multipart email with attachment via Mailtrap...");
            declare
               Attach_Content : constant String :=
                 "Ada 2022 + SPARKTLS Mailtrap attachment test." & ASCII.LF &
                 "Pure Ada/SPARK TLS 1.3/1.2 stack (no OpenSSL)." & ASCII.LF;
               Att : constant SMTP.Client.Attachment_Set :=
                 [1 => SMTP.Client.Base64_Data
                         ("sparktls-test.txt", SMTP.Base64.Encode (Attach_Content))];
            begin
               SMTP.Client.Send
                 (Server      => Server,
                  From        => From_A,
                  To          => [1 => To_A],
                  Subject     => "[SPARKTLS Test] MIME Attachment",
                  Message     => "Please find the test attachment below.",
                  Attachments => Att,
                  Status      => Status);
            end;

            if not SMTP.Is_Ok (Status) then
               Put_Line
                 (Standard_Error,
                  "Attachment email failed (" & SMTP.Image (SMTP.Status_Code (Status)) & "): " &
                  SMTP.Status_Message (Status));
               Ada.Command_Line.Set_Exit_Status (1);
               return;
            end if;
            Put_Line ("  OK: " & SMTP.Status_Message (Status));
            Put_Line ("All Mailtrap tests passed! Check your Mailtrap Sandbox inbox.");
         end;
      end;
   end;
exception
   when E : others =>
      Put_Line (Standard_Error, "Mailtrap test error: " & Ada.Exceptions.Exception_Message (E));
      Ada.Command_Line.Set_Exit_Status (1);
end Test_Mailtrap;
