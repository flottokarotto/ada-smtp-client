pragma Ada_2022;

with Ada.Command_Line;
with Ada.Environment_Variables;
with Ada.Exceptions;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Ada.Text_IO;           use Ada.Text_IO;
with SMTP;
with SMTP.Authentication;
with SMTP.Authentication.Login;
with SMTP.Authentication.Plain;
with SMTP.Client;

procedure Send_Mail is

   procedure Print_Usage is
   begin
      Put_Line ("Usage: send_mail [options]");
      Put_Line ("  --host <host>               SMTP server hostname or IP (required)");
      Put_Line ("  --port <port>               SMTP port (default: 25/587/465 by security)");
      Put_Line ("  --security <mode>           none | starttls | tls (default: starttls)");
      Put_Line ("  --cafile <path>             Custom PEM CA bundle (default: OS trust store)");
      Put_Line ("  --insecure                  Disable TLS certificate & hostname verification");
      Put_Line ("  --allow-insecure-auth       Allow AUTH over unencrypted (--security none) connections");
      Put_Line ("  --auth <mech>               plain | login (default: plain when --user set)");
      Put_Line ("  --user <username>           SMTP authentication username");
      Put_Line ("  --pass <password>           SMTP password (CR/LF stripped; overrides env)");
      Put_Line ("  --pass-env <var>            Env var for password (default: SMTP_PASS; CR/LF stripped)");
      Put_Line ("  --from <addr>               Sender address (required)");
      Put_Line ("  --to <addr>                 Recipient address (repeatable, at least one)");
      Put_Line ("  --cc <addr>                 CC recipient address (repeatable)");
      Put_Line ("  --bcc <addr>                BCC recipient address (repeatable)");
      Put_Line ("  --subject <text>            Email subject");
      Put_Line ("  --body <text>               Email body text");
      Put_Line ("  --attach <file>             File attachment (repeatable)");
      Put_Line ("  --help, -h                  Show this help");
   end Print_Usage;

   Max_Recips : constant := 32;
   subtype Recip_Array is SMTP.Recipients (1 .. Max_Recips);
   Max_Attach : constant := 16;

   Host      : Unbounded_String;
   Port      : Natural := 0;
   Sec       : SMTP.Secure_Connection := SMTP.STARTTLS;
   CA_File   : Unbounded_String;
   Verify    : Boolean := True;
   Allow_Insecure_Auth : Boolean := False;
   Auth_Mech : Unbounded_String := To_Unbounded_String ("plain");
   Username  : Unbounded_String;
   Password  : Unbounded_String;
   Pass_Env  : Unbounded_String := To_Unbounded_String ("SMTP_PASS");
   Has_User  : Boolean := False;
   Has_Pass  : Boolean := False;

   function Strip_Line_Breaks (S : String) return String is
      Result : String (1 .. S'Length);
      Len    : Natural := 0;
   begin
      for C of S loop
         if C /= ASCII.CR and then C /= ASCII.LF then
            Len := Len + 1;
            Result (Len) := C;
         end if;
      end loop;
      return Result (1 .. Len);
   end Strip_Line_Breaks;
   From_Str  : Unbounded_String;
   Subject   : Unbounded_String := To_Unbounded_String ("(no subject)");
   Body_Text : Unbounded_String;

   To_Arr    : Recip_Array;
   To_Count  : Natural := 0;
   CC_Arr    : Recip_Array;
   CC_Count  : Natural := 0;
   BCC_Arr   : Recip_Array;
   BCC_Count : Natural := 0;

   Attachments : SMTP.Client.Attachment_Set (1 .. Max_Attach);
   Attach_Cnt  : Natural := 0;

   I : Positive := 1;

   procedure Next_Arg (Opt : String; Val : out Unbounded_String) is
   begin
      if I >= Ada.Command_Line.Argument_Count then
         Put_Line (Standard_Error, "Missing value for " & Opt);
         Ada.Command_Line.Set_Exit_Status (2);
         raise Program_Error with "Missing argument";
      end if;
      I := I + 1;
      Val := To_Unbounded_String (Ada.Command_Line.Argument (I));
   end Next_Arg;

begin
   if Ada.Command_Line.Argument_Count = 0 then
      Print_Usage;
      return;
   end if;

   while I <= Ada.Command_Line.Argument_Count loop
      declare
         Arg : constant String := Ada.Command_Line.Argument (I);
         Val : Unbounded_String;
      begin
         if Arg = "--help" or else Arg = "-h" then
            Print_Usage;
            return;
         elsif Arg = "--host" then
            Next_Arg (Arg, Host);
         elsif Arg = "--port" then
            Next_Arg (Arg, Val);
            Port := Natural'Value (To_String (Val));
         elsif Arg = "--security" then
            Next_Arg (Arg, Val);
            declare
               Mode : constant String := To_String (Val);
            begin
               if Mode = "none" then
                  Sec := SMTP.No;
               elsif Mode = "starttls" then
                  Sec := SMTP.STARTTLS;
               elsif Mode = "tls" then
                  Sec := SMTP.TLS;
               else
                  Put_Line (Standard_Error, "Unknown security mode: " & Mode);
                  Ada.Command_Line.Set_Exit_Status (2);
                  return;
               end if;
            end;
         elsif Arg = "--cafile" then
            Next_Arg (Arg, CA_File);
         elsif Arg = "--insecure" then
            Verify := False;
         elsif Arg = "--allow-insecure-auth" then
            Allow_Insecure_Auth := True;
         elsif Arg = "--auth" then
            Next_Arg (Arg, Auth_Mech);
         elsif Arg = "--user" then
            Next_Arg (Arg, Username);
            Has_User := True;
         elsif Arg = "--pass" then
            Next_Arg (Arg, Val);
            Password := To_Unbounded_String (Strip_Line_Breaks (To_String (Val)));
            Has_Pass := True;
         elsif Arg = "--pass-env" then
            Next_Arg (Arg, Pass_Env);
         elsif Arg = "--from" then
            Next_Arg (Arg, From_Str);
         elsif Arg = "--to" then
            if To_Count >= Max_Recips then
               Put_Line (Standard_Error, "Too many --to recipients");
               Ada.Command_Line.Set_Exit_Status (2);
               return;
            end if;
            Next_Arg (Arg, Val);
            To_Count := To_Count + 1;
            To_Arr (To_Count) := SMTP.Parse (To_String (Val));
         elsif Arg = "--cc" then
            if CC_Count >= Max_Recips then
               Put_Line (Standard_Error, "Too many --cc recipients");
               Ada.Command_Line.Set_Exit_Status (2);
               return;
            end if;
            Next_Arg (Arg, Val);
            CC_Count := CC_Count + 1;
            CC_Arr (CC_Count) := SMTP.Parse (To_String (Val));
         elsif Arg = "--bcc" then
            if BCC_Count >= Max_Recips then
               Put_Line (Standard_Error, "Too many --bcc recipients");
               Ada.Command_Line.Set_Exit_Status (2);
               return;
            end if;
            Next_Arg (Arg, Val);
            BCC_Count := BCC_Count + 1;
            BCC_Arr (BCC_Count) := SMTP.Parse (To_String (Val));
         elsif Arg = "--subject" then
            Next_Arg (Arg, Subject);
         elsif Arg = "--body" then
            Next_Arg (Arg, Body_Text);
         elsif Arg = "--attach" then
            if Attach_Cnt >= Max_Attach then
               Put_Line (Standard_Error, "Too many --attach arguments");
               Ada.Command_Line.Set_Exit_Status (2);
               return;
            end if;
            Next_Arg (Arg, Val);
            Attach_Cnt := Attach_Cnt + 1;
            Attachments (Attach_Cnt) := SMTP.Client.File (To_String (Val));
         else
            Put_Line (Standard_Error, "Unknown option: " & Arg);
            Ada.Command_Line.Set_Exit_Status (2);
            return;
         end if;
      end;
      I := I + 1;
   end loop;

   if Host = Null_Unbounded_String
     or else From_Str = Null_Unbounded_String
     or else (To_Count = 0 and then CC_Count = 0 and then BCC_Count = 0)
   then
      Put_Line (Standard_Error, "Error: --host, --from, and at least one recipient are required.");
      Ada.Command_Line.Set_Exit_Status (2);
      return;
   end if;

   if Has_User and then not Has_Pass then
      declare
         Env_Name : constant String := To_String (Pass_Env);
      begin
         if Env_Name'Length > 0 and then Ada.Environment_Variables.Exists (Env_Name) then
            Password :=
              To_Unbounded_String
                (Strip_Line_Breaks (Ada.Environment_Variables.Value (Env_Name)));
         end if;
      end;

      if Password = Null_Unbounded_String then
         Put_Line
           (Standard_Error,
            "Error: password missing; set " & To_String (Pass_Env) &
            " (or pass --pass-env <var> / --pass)");
         Ada.Command_Line.Set_Exit_Status (2);
         return;
      end if;
   end if;

   declare
      Plain_Cred : aliased constant SMTP.Authentication.Plain.Credential :=
        SMTP.Authentication.Plain.Initialize
          (To_String (Username), To_String (Password));
      Login_Cred : aliased constant SMTP.Authentication.Login.Credential :=
        SMTP.Authentication.Login.Initialize
          (To_String (Username), To_String (Password));
      Cred_Ptr   : access constant SMTP.Authentication.Credential'Class := null;
   begin
      if Has_User then
         if To_String (Auth_Mech) = "plain" then
            Cred_Ptr := Plain_Cred'Access;
         elsif To_String (Auth_Mech) = "login" then
            Cred_Ptr := Login_Cred'Access;
         else
            Put_Line (Standard_Error, "Unsupported --auth mechanism: " & To_String (Auth_Mech));
            Ada.Command_Line.Set_Exit_Status (2);
            return;
         end if;
      end if;

      declare
         Server : constant SMTP.Receiver :=
           SMTP.Client.Initialize
             (Server_Name         => To_String (Host),
              Port                => Port,
              Security            => Sec,
              Credential          => Cred_Ptr,
              CA_File             => To_String (CA_File),
              Verify_Certificate  => Verify,
              Allow_Insecure_Auth => Allow_Insecure_Auth);
         From_Addr : constant SMTP.E_Mail_Data := SMTP.Parse (To_String (From_Str));
         Status    : SMTP.Status;
      begin
         SMTP.Client.Send
           (Server      => Server,
            From        => From_Addr,
            To          => To_Arr (1 .. To_Count),
            Subject     => To_String (Subject),
            Message     => To_String (Body_Text),
            Attachments => Attachments (1 .. Attach_Cnt),
            Status      => Status,
            CC          => CC_Arr (1 .. CC_Count),
            BCC         => BCC_Arr (1 .. BCC_Count));

         if SMTP.Is_Ok (Status) then
            Put_Line ("Mail sent: " & SMTP.Status_Message (Status));
         else
            Put_Line
              (Standard_Error,
               "SMTP error (" & SMTP.Image (SMTP.Status_Code (Status)) & "): " &
               SMTP.Status_Message (Status));
            Ada.Command_Line.Set_Exit_Status (1);
         end if;
      end;
   end;
exception
   when E : others =>
      Put_Line (Standard_Error, "Error: " & Ada.Exceptions.Exception_Message (E));
      Ada.Command_Line.Set_Exit_Status (1);
end Send_Mail;
