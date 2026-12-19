pragma Ada_2022;

with Ada.Command_Line;
with Ada.Exceptions;
with Ada.Streams;
with Ada.Text_IO; use Ada.Text_IO;
with SMTP;
with SMTP.Authentication;
with SMTP.Authentication.Login;
with SMTP.Authentication.Plain;
with SMTP.Base64;
with SMTP.Client;

procedure Test_SMTP is

   use type SMTP.Reply_Code;

   procedure Assert (Cond : Boolean; Msg : String) is
   begin
      if not Cond then
         raise Program_Error with "Assertion failed: " & Msg;
      end if;
   end Assert;

   procedure Run_Unit_Tests is
      A1 : constant SMTP.E_Mail_Data := SMTP.E_Mail ("Alice Example", "alice@example.com");
      A2 : constant SMTP.E_Mail_Data := SMTP.Parse ("Bob <bob@example.org>");
      A3 : constant SMTP.E_Mail_Data := SMTP.Parse ("carol@example.net (Carol)");
      A4 : constant SMTP.E_Mail_Data := SMTP.Parse ("dave@example.io");
      A5 : constant SMTP.E_Mail_Data := SMTP.Parse ("""Quoted, Name"" <q@example.com>");
      S  : SMTP.Status;
   begin
      Assert (SMTP.Image (A1, SMTP.Full) = "Alice Example <alice@example.com>", "A1 Full");
      Assert (SMTP.Image (A1, SMTP.Name) = "Alice Example", "A1 Name");
      Assert (SMTP.Image (A1, SMTP.Address) = "alice@example.com", "A1 Address");
      Assert (SMTP.Image (A2, SMTP.Full) = "Bob <bob@example.org>", "A2 Parse");
      Assert (SMTP.Image (A3, SMTP.Full) = "Carol <carol@example.net>", "A3 Parse");
      Assert (SMTP.Image (A4, SMTP.Full) = "dave@example.io", "A4 Parse");
      Assert (SMTP.Image (A5, SMTP.Name) = "Quoted, Name", "A5 Name");
      Assert (SMTP.Image (A5, SMTP.Full) = """Quoted, Name"" <q@example.com>", "A5 Full quoted");

      --  Display name quoting/escaping and round-trip Parse
      declare
         Special : constant SMTP.E_Mail_Data :=
           SMTP.E_Mail ("Evil <a@b.com>, ""x""", "user@example.com");
         Rendered : constant String := SMTP.Image (Special, SMTP.Full);
         Parsed   : constant SMTP.E_Mail_Data := SMTP.Parse (Rendered);
      begin
         Assert
           (Rendered = """Evil <a@b.com>, \""x\"""" <user@example.com>",
            "Display name quoting/escaping: " & Rendered);
         Assert
           (SMTP.Image (Parsed, SMTP.Name) = "Evil <a@b.com>, ""x"""
            and then SMTP.Image (Parsed, SMTP.Address) = "user@example.com",
            "Quoted display name round-trip");
      end;

      --  Address injection rejection
      declare
         Bad_Addrs : constant array (Positive range <>) of String (1 .. 20) :=
           ["a@b.com> SIZE=999   ",
            "a b@example.com     ",
            "<a@b.com> trailing  ",
            "a" & ASCII.ESC & "@example.com      "];
      begin
         for Raw of Bad_Addrs loop
            declare
               End_Pos : Natural := Raw'Last;
               Raised  : Boolean := False;
            begin
               while End_Pos >= Raw'First and then Raw (End_Pos) = ' ' loop
                  End_Pos := End_Pos - 1;
               end loop;
               begin
                  declare
                     Ignored : constant SMTP.E_Mail_Data :=
                       SMTP.Parse (Raw (Raw'First .. End_Pos));
                     pragma Unreferenced (Ignored);
                  begin
                     null;
                  end;
               exception
                  when Constraint_Error =>
                     Raised := True;
               end;
               Assert (Raised, "Malformed address rejected: " & Raw (Raw'First .. End_Pos));
            end;
         end loop;
      end;

      Assert (SMTP.Image (SMTP.Service_Ready) = "220", "Reply_Code Image");
      Assert (SMTP.Message (SMTP.Requested_Action_Ok) = "250 Requested mail action okay, completed", "Reply_Code Message");
      Assert (SMTP.Message (355) = "355 Unknown SMTP reply code", "Unknown Reply_Code Message is total");

      declare
         Raised : Boolean := False;
      begin
         begin
            declare
               Dummy : constant String := SMTP.Name (299);
               pragma Unreferenced (Dummy);
            begin
               null;
            end;
         exception
            when SMTP.Reply_Code_Error =>
               Raised := True;
         end;
         Assert (Raised, "Unknown Reply_Code raises Reply_Code_Error");
      end;

      SMTP.Clear (S);
      Assert (SMTP.Is_Ok (S), "Cleared status is OK");
      Assert (SMTP.Status_Code (S) = SMTP.Requested_Action_Ok, "Cleared status code is 250");
      Assert (SMTP.Status_Message (S) = "", "Cleared status message is empty");
      Assert (SMTP.Warnings (S) = "", "Cleared warnings is empty");

      --  RFC 4648 Base64 vectors
      Assert (SMTP.Base64.Encode ("") = "", "Base64 empty");
      Assert (SMTP.Base64.Encode ("f") = "Zg==", "Base64 f");
      Assert (SMTP.Base64.Encode ("fo") = "Zm8=", "Base64 fo");
      Assert (SMTP.Base64.Encode ("foo") = "Zm9v", "Base64 foo");
      Assert (SMTP.Base64.Encode ("foobar") = "Zm9vYmFy", "Base64 foobar");
      Assert
        (SMTP.Base64.Encode (ASCII.NUL & "user" & ASCII.NUL & "pass") = "AHVzZXIAcGFzcw==",
         "Base64 AUTH PLAIN");

      --  MIME 76-char line wrapping
      declare
         Long_Data : constant Ada.Streams.Stream_Element_Array (1 .. 60) := [others => 65];
         Wrapped   : constant String := SMTP.Base64.Encode_MIME (Long_Data);
      begin
         Assert (Wrapped'Length = 82, "Base64 MIME wrap length: " & Natural'Image (Wrapped'Length));
         Assert (Wrapped (77) = ASCII.CR and then Wrapped (78) = ASCII.LF, "Base64 MIME wrap CRLF");
      end;

      --  Default Security => STARTTLS / Port auto-selection & Credential Clear
      declare
         use type SMTP.Secure_Connection;
         Srv_Default : constant SMTP.Receiver := SMTP.Client.Initialize ("smtp.example.com");
         Srv_No      : constant SMTP.Receiver :=
           SMTP.Client.Initialize ("smtp.example.com", Security => SMTP.No);
         Srv_TLS     : constant SMTP.Receiver :=
           SMTP.Client.Initialize ("smtp.example.com", Security => SMTP.TLS);
         pragma Unreferenced (Srv_Default, Srv_No, Srv_TLS);
      begin
         null;
      end;

      --  AUTH Image & Clear checks
      declare
         P : SMTP.Authentication.Plain.Credential :=
           SMTP.Authentication.Plain.Initialize ("user", "pass");
         L : SMTP.Authentication.Login.Credential :=
           SMTP.Authentication.Login.Initialize ("user", "pass");
      begin
         Assert (SMTP.Authentication.Plain.Mechanism (P) = "PLAIN", "Plain Mechanism");
         Assert (SMTP.Authentication.Login.Mechanism (L) = "LOGIN", "Login Mechanism");
         Assert (SMTP.Authentication.Plain.Image (P) = "AHVzZXIAcGFzcw==", "Plain Image");
         Assert (SMTP.Authentication.Login.Image (L) = "dXNlcg==", "Login Image");
         SMTP.Authentication.Plain.Clear (P);
         SMTP.Authentication.Login.Clear (L);
         Assert (SMTP.Authentication.Plain.Image (P) = "AAA=", "Plain Image after Clear");
         Assert (SMTP.Authentication.Login.Image (L) = "", "Login Image after Clear");
      end;

      --  Header injection rejection (CR/LF and control characters in Subject)
      declare
         Srv      : constant SMTP.Receiver :=
           SMTP.Client.Initialize ("127.0.0.1", Port => 2525, Security => SMTP.No);
         Injected : Boolean := False;
         Ctrl_Esc : Boolean := False;
         Ctrl_Del : Boolean := False;
      begin
         begin
            SMTP.Client.Send
              (Server  => Srv,
               From    => A1,
               To      => A2,
               Subject => "Bad" & ASCII.CR & ASCII.LF & "Bcc: evil@example.com",
               Message => "hi",
               Status  => S);  --  adalang-analyzer: ignore Dead_Store -- rationale: negative test expects Constraint_Error before Status is read
         exception
            when Constraint_Error =>
               Injected := True;
         end;
         Assert (Injected, "CR/LF in Subject rejected");

         begin
            SMTP.Client.Send
              (Server  => Srv,
               From    => A1,
               To      => A2,
               Subject => "Bad" & ASCII.ESC & "Subject",
               Message => "hi",
               Status  => S);  --  adalang-analyzer: ignore Dead_Store -- rationale: negative test expects Constraint_Error before Status is read
         exception
            when Constraint_Error =>
               Ctrl_Esc := True;
         end;
         Assert (Ctrl_Esc, "ESC in Subject rejected");

         begin
            declare
               Bad_Att : constant SMTP.Client.Attachment :=
                 SMTP.Client.Base64_Data ("bad" & ASCII.DEL & ".txt", "SGVsbG8=");
               pragma Unreferenced (Bad_Att);
            begin
               null;
            end;
         exception
            when Constraint_Error =>
               Ctrl_Del := True;
         end;
         Assert (Ctrl_Del, "DEL in Attachment name rejected");
      end;

      --  Base64_Data payload validation
      declare
         Bad_B64 : constant array (Positive range <>) of Natural := [1, 2, 3, 4];
         pragma Unreferenced (Bad_B64);

         procedure Expect_Bad_B64 (Content : String) is
            Raised : Boolean := False;
         begin
            begin
               declare
                  Att : constant SMTP.Client.Attachment :=
                    SMTP.Client.Base64_Data ("ok.bin", Content);
                  pragma Unreferenced (Att);
               begin
                  null;
               end;
            exception
               when Constraint_Error =>
                  Raised := True;
            end;
            Assert (Raised, "Invalid Base64 rejected: " & Content);
         end Expect_Bad_B64;

         Valid_Att : constant SMTP.Client.Attachment :=
           SMTP.Client.Base64_Data ("ok.bin", "SGVs" & ASCII.LF & " bG8=");
         pragma Unreferenced (Valid_Att);
      begin
         Expect_Bad_B64 ("not!base64");
         Expect_Bad_B64 ("--boundary");
         Expect_Bad_B64 ("ABC");
         Expect_Bad_B64 ("A=AA");
      end;

      --  Missing file attachment raises Constraint_Error before network connect
      declare
         Srv     : constant SMTP.Receiver :=
           SMTP.Client.Initialize ("127.0.0.1", Port => 2525, Security => SMTP.No);
         Missing : Boolean := False;
      begin
         begin
            SMTP.Client.Send
              (Server      => Srv,
               From        => A1,
               To          => A2,
               Subject     => "Attach",
               Message     => "hi",
               Attachments => [1 => SMTP.Client.File ("/nonexistent/file_12345.bin")],
               Status      => S);  --  adalang-analyzer: ignore Dead_Store -- rationale: negative test expects Constraint_Error before Status is read
         exception
            when Constraint_Error =>
               Missing := True;
         end;
         Assert (Missing, "Missing attachment raises Constraint_Error");
      end;

      Put_Line ("Unit tests passed.");
   end Run_Unit_Tests;

   Scenario : constant String :=
     (if Ada.Command_Line.Argument_Count >= 1
      then Ada.Command_Line.Argument (1)
      else "--unit");

begin
   if Scenario = "--unit" then
      Run_Unit_Tests;
      return;
   end if;

   --  Live integration test scenarios:
   --    test_smtp <scenario> <host> <port> [arg4] [arg5]
   declare
      Host   : constant String := Ada.Command_Line.Argument (2);
      Port   : constant Positive := Positive'Value (Ada.Command_Line.Argument (3));
      Arg4   : constant String :=
        (if Ada.Command_Line.Argument_Count >= 4 then Ada.Command_Line.Argument (4) else "");
      Arg5   : constant String :=
        (if Ada.Command_Line.Argument_Count >= 5 then Ada.Command_Line.Argument (5) else "");
      From_A : constant SMTP.E_Mail_Data := SMTP.E_Mail ("Sender Name", "sender@example.com");
      To_A   : constant SMTP.E_Mail_Data := SMTP.E_Mail ("Alice", "alice@example.com");
      CC_A   : constant SMTP.E_Mail_Data := SMTP.E_Mail ("Bob", "bob@example.com");
      BCC_A  : constant SMTP.E_Mail_Data := SMTP.E_Mail ("Hidden", "bcc@example.com");
      Status : SMTP.Status;
   begin
      if Scenario = "plain_bcc_dot" then
         declare
            Srv  : constant SMTP.Receiver :=
              SMTP.Client.Initialize (Host, Port => Port, Security => SMTP.No);
            Body_Str : constant String :=
              "Line 1" & ASCII.LF &
              ".dotline" & ASCII.LF &
              "..twodots" & ASCII.LF &
              "." & ASCII.LF &
              "Last line";
         begin
            SMTP.Client.Send
              (Server  => Srv,
               From    => From_A,
               To      => To_A,
               Subject => "Plain + Dot Stuffing",
               Message => Body_Str,
               Status  => Status,
               CC      => [1 => CC_A],
               BCC     => [1 => BCC_A]);
            Assert (SMTP.Is_Ok (Status), "plain_bcc_dot failed: " & SMTP.Status_Message (Status));
         end;

      elsif Scenario = "starttls_plain" then
         declare
            Auth : aliased constant SMTP.Authentication.Plain.Credential :=
              SMTP.Authentication.Plain.Initialize ("testuser", "s3cr3t!");
            Srv  : constant SMTP.Receiver :=
              SMTP.Client.Initialize
                (Server_Name => Host,
                 Port        => Port,
                 Security    => SMTP.STARTTLS,
                 Credential  => Auth'Access,
                 CA_File     => Arg4);
         begin
            SMTP.Client.Send
              (Server  => Srv,
               From    => From_A,
               To      => To_A,
               Subject => "STARTTLS TLS 1.3 + AUTH PLAIN",
               Message => "Encrypted via SPARKTLS!",
               Status  => Status);
            Assert (SMTP.Is_Ok (Status), "starttls_plain failed: " & SMTP.Status_Message (Status));
         end;

      elsif Scenario = "starttls_login" then
         declare
            Auth : aliased constant SMTP.Authentication.Login.Credential :=
              SMTP.Authentication.Login.Initialize ("loginuser", "loginpass!");
            Srv  : constant SMTP.Receiver :=
              SMTP.Client.Initialize
                (Server_Name => Host,
                 Port        => Port,
                 Security    => SMTP.STARTTLS,
                 Credential  => Auth'Access,
                 CA_File     => Arg4);
         begin
            SMTP.Client.Send
              (Server  => Srv,
               From    => From_A,
               To      => To_A,
               Subject => "STARTTLS TLS 1.2 + AUTH LOGIN",
               Message => "TLS 1.2 + AUTH LOGIN via SPARKTLS!",
               Status  => Status);
            Assert (SMTP.Is_Ok (Status), "starttls_login failed: " & SMTP.Status_Message (Status));
         end;

      elsif Scenario = "tls_attachments" then
         declare
            Srv : constant SMTP.Receiver :=
              SMTP.Client.Initialize
                (Server_Name => Host,
                 Port        => Port,
                 Security    => SMTP.TLS,
                 CA_File     => Arg4);
            Att : constant SMTP.Client.Attachment_Set :=
              [1 => SMTP.Client.File (Arg5),
               2 => SMTP.Client.Base64_Data ("inline.txt", SMTP.Base64.Encode ("Inline-Data-123"))];
         begin
            SMTP.Client.Send
              (Server      => Srv,
               From        => From_A,
               To          => [1 => To_A],
               Subject     => "SMTPS + Attachments",
               Message     => "See attached files.",
               Attachments => Att,
               Status      => Status);
            Assert (SMTP.Is_Ok (Status), "tls_attachments failed: " & SMTP.Status_Message (Status));
         end;

      elsif Scenario = "source_and_file" then
         declare
            Srv : constant SMTP.Receiver :=
              SMTP.Client.Initialize
                (Server_Name => Host,
                 Port        => Port,
                 Security    => SMTP.STARTTLS,
                 CA_File     => Arg4);
            Raw_Email : constant String :=
              "From: sender@example.com" & ASCII.CR & ASCII.LF &
              "To: alice@example.com" & ASCII.CR & ASCII.LF &
              "Subject: Raw Source" & ASCII.CR & ASCII.LF &
              ASCII.CR & ASCII.LF &
              "Pre-composed body.";
         begin
            SMTP.Client.Send
              (Server   => Srv,
               From     => From_A,
               To       => To_A,
               Subject  => "Message_File Test",
               Filename => SMTP.Client.Message_File (Arg5),
               Status   => Status);
            Assert (SMTP.Is_Ok (Status), "Message_File send failed: " & SMTP.Status_Message (Status));

            SMTP.Client.Send
              (Server => Srv,
               From   => From_A,
               To     => [1 => To_A],
               Source => Raw_Email,
               Status => Status);
            Assert (SMTP.Is_Ok (Status), "Raw Source send failed: " & SMTP.Status_Message (Status));
         end;

      elsif Scenario = "partial_rcpt" then
         declare
            Srv   : constant SMTP.Receiver :=
              SMTP.Client.Initialize (Host, Port => Port, Security => SMTP.No);
            Bad_A : constant SMTP.E_Mail_Data := SMTP.E_Mail ("Bad", "reject@example.com");
         begin
            --  To_All => True should fail on rejected recipient
            SMTP.Client.Send
              (Server  => Srv,
               From    => From_A,
               To      => [1 => Bad_A, 2 => To_A],
               Subject => "To_All True",
               Message => "Should abort",
               Status  => Status,
               To_All  => True);
            Assert (not SMTP.Is_Ok (Status), "To_All => True must fail on 550");
            Assert (SMTP.Status_Code (Status) = 550, "Expected 550 code");

            --  To_All => False should succeed with warning
            SMTP.Client.Send
              (Server  => Srv,
               From    => From_A,
               To      => [1 => Bad_A, 2 => To_A],
               Subject => "To_All False",
               Message => "Partial delivery OK",
               Status  => Status,
               To_All  => False);
            Assert (SMTP.Is_Ok (Status), "To_All => False must succeed: " & SMTP.Status_Message (Status));
            Assert (SMTP.Warnings (Status)'Length > 0, "Expected non-empty Warnings");
         end;

      elsif Scenario = "untrusted_reject" then
         declare
            Srv : constant SMTP.Receiver :=
              SMTP.Client.Initialize
                (Server_Name        => Host,
                 Port               => Port,
                 Security           => SMTP.TLS,
                 CA_File            => Arg4,
                 Verify_Certificate => True);
            Rejected : Boolean := False;
         begin
            begin
               SMTP.Client.Send
                 (Server  => Srv,
                  From    => From_A,
                  To      => To_A,
                  Subject => "Should fail TLS",
                  Message => "hi",
                  Status  => Status);
            exception
               when SMTP.Server_Error =>
                  Rejected := True;
            end;
            Assert (Rejected, "Untrusted CA must raise Server_Error");
         end;

      elsif Scenario = "untrusted_insecure" then
         declare
            Srv : constant SMTP.Receiver :=
              SMTP.Client.Initialize
                (Server_Name        => Host,
                 Port               => Port,
                 Security           => SMTP.TLS,
                 Verify_Certificate => False);
         begin
            SMTP.Client.Send
              (Server  => Srv,
               From    => From_A,
               To      => To_A,
               Subject => "Insecure Skip Verify",
               Message => "Accepted with Verify_Certificate => False",
               Status  => Status);
            Assert (SMTP.Is_Ok (Status), "untrusted_insecure failed: " & SMTP.Status_Message (Status));
         end;

      elsif Scenario = "auth_reject_plaintext" then
         declare
            Auth : aliased constant SMTP.Authentication.Plain.Credential :=
              SMTP.Authentication.Plain.Initialize ("testuser", "s3cr3t!");
            Srv  : constant SMTP.Receiver :=
              SMTP.Client.Initialize
                (Server_Name => Host,
                 Port        => Port,
                 Security    => SMTP.No,
                 Credential  => Auth'Access);
            Rejected : Boolean := False;
         begin
            begin
               SMTP.Client.Send
                 (Server  => Srv,
                  From    => From_A,
                  To      => To_A,
                  Subject => "Must fail before connect",
                  Message => "hi",
                  Status  => Status);
            exception
               when SMTP.Server_Error =>
                  Rejected := True;
            end;
            Assert (Rejected, "Plaintext AUTH without Allow_Insecure_Auth must raise Server_Error");
         end;

      elsif Scenario = "auth_allow_plaintext" then
         declare
            Auth : aliased constant SMTP.Authentication.Plain.Credential :=
              SMTP.Authentication.Plain.Initialize ("testuser", "s3cr3t!");
            Srv  : constant SMTP.Receiver :=
              SMTP.Client.Initialize
                (Server_Name         => Host,
                 Port                => Port,
                 Security            => SMTP.No,
                 Credential          => Auth'Access,
                 Allow_Insecure_Auth => True);
         begin
            SMTP.Client.Send
              (Server  => Srv,
               From    => From_A,
               To      => To_A,
               Subject => "Explicit plaintext auth",
               Message => "Allowed via opt-in",
               Status  => Status);
            Assert (SMTP.Is_Ok (Status), "auth_allow_plaintext failed: " & SMTP.Status_Message (Status));
         end;

      elsif Scenario = "auth_missing_cap" then
         declare
            Auth : aliased constant SMTP.Authentication.Plain.Credential :=
              SMTP.Authentication.Plain.Initialize ("testuser", "s3cr3t!");
            Srv  : constant SMTP.Receiver :=
              SMTP.Client.Initialize
                (Server_Name => Host,
                 Port        => Port,
                 Security    => SMTP.STARTTLS,
                 Credential  => Auth'Access,
                 CA_File     => Arg4);
            Rejected : Boolean := False;
         begin
            begin
               SMTP.Client.Send
                 (Server  => Srv,
                  From    => From_A,
                  To      => To_A,
                  Subject => "Missing AUTH PLAIN cap",
                  Message => "hi",
                  Status  => Status);
            exception
               when SMTP.Server_Error =>
                  Rejected := True;
            end;
            Assert (Rejected, "Missing AUTH capability in EHLO must raise Server_Error");
         end;

      elsif Scenario = "utf8_wrap_dedup" then
         declare
            Srv : constant SMTP.Receiver :=
              SMTP.Client.Initialize (Host, Port => Port, Security => SMTP.No);
            UTF8_From : constant SMTP.E_Mail_Data :=
              SMTP.E_Mail ("Jörg Grüße", "sender@example.com");
            To_List : constant SMTP.Recipients :=
              [1 => SMTP.E_Mail ("Ärna", "alice@example.com"),
               2 => SMTP.E_Mail ("Dup", "alice@Example.COM")];
            CC_List : constant SMTP.Recipients :=
              [1 => SMTP.E_Mail ("Bob", "bob@example.org"),
               2 => SMTP.E_Mail ("Alice CC", "alice@example.com")];
            BCC_List : constant SMTP.Recipients :=
              [1 => SMTP.E_Mail ("Hidden", "bob@EXAMPLE.org"),
               2 => SMTP.E_Mail ("BCC Only", "bcc@example.net")];
            Long_Line : constant String (1 .. 1200) := [others => 'x'];
            Body_Msg  : constant String :=
              "Grüße mit Umlauten äöüß = 100% und langer Zeile:" &
              ASCII.LF & Long_Line;
            Att : constant SMTP.Client.Attachment_Set :=
              [1 => SMTP.Client.Base64_Data
                 ("Übersicht ""2026"".txt", SMTP.Base64.Encode ("test-data"))];
         begin
            SMTP.Client.Send
              (Server      => Srv,
               From        => UTF8_From,
               To          => To_List,
               Subject     => "Prüfung: Umlaute äöüß und langes Betreff-Encoding über 45 Bytes",
               Message     => Body_Msg,
               Attachments => Att,
               Status      => Status,
               CC          => CC_List,
               BCC         => BCC_List);
            Assert (SMTP.Is_Ok (Status), "utf8_wrap_dedup failed: " & SMTP.Status_Message (Status));
         end;

      else
         raise Program_Error with "Unknown test scenario: " & Scenario;
      end if;
   end;
exception
   when E : others =>
      Put_Line (Standard_Error, "FAIL: " & Ada.Exceptions.Exception_Message (E));
      Ada.Command_Line.Set_Exit_Status (1);
end Test_SMTP;
