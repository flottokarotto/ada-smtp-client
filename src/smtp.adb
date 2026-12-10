pragma Ada_2022;

with Ada.Strings;
with Ada.Strings.Fixed;

package body SMTP is

   function Trim (S : String) return String is
     (Ada.Strings.Fixed.Trim (S, Ada.Strings.Both));

   ----------------
   -- Initialize --
   ----------------

   function Initialize
     (Server_Name        : String;
      Port               : Natural := Default_SMTP_Port;
      Security           : Secure_Connection := No;
      Family             : Family_Type := Family_Unspec;
      Credential         : access constant Authentication.Credential'Class := null;
      Timeout            : Duration := 30.0;
      CA_File            : String := "";
      Verify_Certificate : Boolean := True;
      Client_Domain      : String := "")
      return Receiver
   is
      Effective_Port : Natural := Port;
   begin
      if Server_Name'Length = 0 then
         raise Constraint_Error with "SMTP server name cannot be empty";
      end if;

      if Effective_Port = 0 then
         case Security is
            when No       => Effective_Port := Default_SMTP_Port;
            when STARTTLS => Effective_Port := Default_Submission_Port;
            when TLS      => Effective_Port := Default_SMTPS_Port;
         end case;
      end if;

      return
        (Family             => Family,
         Name               => To_Unbounded_String (Server_Name),
         Port               => Effective_Port,
         Security           => Security,
         Auth               => Credential,
         Timeout            => Timeout,
         CA_File            => To_Unbounded_String (CA_File),
         Verify_Certificate => Verify_Certificate,
         Client_Domain      => To_Unbounded_String (Client_Domain));
   end Initialize;

   -----------
   -- Image --
   -----------

   function Image (R : Reply_Code) return String is
      Img : constant String := Reply_Code'Image (R);
   begin
      return Img (Img'First + 1 .. Img'Last);
   end Image;

   ----------
   -- Name --
   ----------

   function Name (R : Reply_Code) return String is
   begin
      case R is
         when 211 => return "System status, or system help reply";
         when 214 => return "Help message";
         when 220 => return "Service ready";
         when 221 => return "Service closing transmission channel";
         when 235 => return "Authentication successful";
         when 250 => return "Requested mail action okay, completed";
         when 251 => return "User not local; will forward";
         when 252 => return "Cannot VRFY user, but will accept message";
         when 334 => return "Server challenge";
         when 354 => return "Start mail input; end with <CRLF>.<CRLF>";
         when 421 => return "Service not available, closing transmission channel";
         when 450 => return "Requested mail action not taken: mailbox unavailable";
         when 451 => return "Requested action aborted: local error in processing";
         when 452 => return "Requested action not taken: insufficient system storage";
         when 454 => return "Temporary authentication failure";
         when 500 => return "Syntax error, command unrecognized";
         when 501 => return "Syntax error in parameters or arguments";
         when 502 => return "Command not implemented";
         when 503 => return "Bad sequence of commands";
         when 504 => return "Command parameter not implemented";
         when 530 => return "Authentication required";
         when 534 => return "Authentication mechanism is too weak";
         when 535 => return "Authentication credentials invalid";
         when 538 => return "Encryption required for requested authentication mechanism";
         when 550 => return "Requested action not taken: mailbox unavailable";
         when 551 => return "User not local";
         when 552 => return "Requested mail action aborted: exceeded storage allocation";
         when 553 => return "Requested action not taken: mailbox name not allowed";
         when 554 => return "Transaction failed";
         when others =>
            raise Reply_Code_Error with "Unknown SMTP reply code " & Image (R);
      end case;
   end Name;

   -------------
   -- Message --
   -------------

   function Message (R : Reply_Code) return String is
     (Image (R) & ' ' & Name (R));

   -----------
   -- Is_Ok --
   -----------

   function Is_Ok (Status : SMTP.Status) return Boolean is
     (Status.Code in 200 .. 299);

   --------------------
   -- Status_Message --
   --------------------

   function Status_Message (Status : SMTP.Status) return String is
     (To_String (Status.Reason));

   --------------
   -- Warnings --
   --------------

   function Warnings (Status : SMTP.Status) return String is
     (To_String (Status.Warnings));

   -----------------
   -- Status_Code --
   -----------------

   function Status_Code (Status : SMTP.Status) return Reply_Code is
     (Status.Code);

   -----------
   -- Clear --
   -----------

   procedure Clear (Status : in out SMTP.Status) is
   begin
      Status.Code     := Requested_Action_Ok;
      Status.Reason   := Null_Unbounded_String;
      Status.Warnings := Null_Unbounded_String;
   end Clear;

   -----------
   -- Image --
   -----------

   function Image
     (E_Mail : E_Mail_Data;
      Mode   : Address_Mode := Full) return String
   is
      N : constant String := To_String (E_Mail.Name);
      A : constant String := To_String (E_Mail.Address);
   begin
      case Mode is
         when Address =>
            return A;
         when Name =>
            return N;
         when Full =>
            if N'Length = 0 then
               return A;
            else
               return N & " <" & A & ">";
            end if;
      end case;
   end Image;

   ------------
   -- E_Mail --
   ------------

   function E_Mail (Name : String; Address : String) return E_Mail_Data is
      Clean_Addr : constant String := Trim (Address);
      Clean_Name : constant String := Trim (Name);
   begin
      if Clean_Addr'Length = 0 then
         raise Constraint_Error with "E-mail address cannot be empty";
      end if;
      return
        (Name    => To_Unbounded_String (Clean_Name),
         Address => To_Unbounded_String (Clean_Addr));
   end E_Mail;

   -----------
   -- Parse --
   -----------

   function Parse (E_Mail : String) return E_Mail_Data is
      S     : constant String := Trim (E_Mail);
      LT    : Natural;
      GT    : Natural;
      LP    : Natural;
      RP    : Natural;
      At_Pos : Natural;
   begin
      if S'Length = 0 then
         raise Constraint_Error with "Empty e-mail address";
      end if;

      LT := Ada.Strings.Fixed.Index (S, "<");
      GT := Ada.Strings.Fixed.Index (S, ">");

      if LT > 0 or else GT > 0 then
         if LT = 0 or else GT <= LT + 1 then
            raise Constraint_Error with "Invalid angle-bracket e-mail: " & S;
         end if;

         declare
            Addr     : constant String := Trim (S (LT + 1 .. GT - 1));
            Raw_Name : constant String := Trim (S (S'First .. LT - 1));
            Name     : constant String :=
              (if Raw_Name'Length >= 2
                 and then Raw_Name (Raw_Name'First) = '"'
                 and then Raw_Name (Raw_Name'Last) = '"'
               then Trim (Raw_Name (Raw_Name'First + 1 .. Raw_Name'Last - 1))
               else Raw_Name);
         begin
            At_Pos := Ada.Strings.Fixed.Index (Addr, "@");
            if At_Pos = 0 or else At_Pos = Addr'First or else At_Pos = Addr'Last then
               raise Constraint_Error with "Invalid e-mail address: " & Addr;
            end if;

            return SMTP.E_Mail (Name => Name, Address => Addr);
         end;
      end if;

      LP := Ada.Strings.Fixed.Index (S, "(");
      RP := Ada.Strings.Fixed.Index (S, ")");

      if LP > 0 or else RP > 0 then
         if LP = 0 or else RP <= LP then
            raise Constraint_Error with "Invalid parenthesized e-mail: " & S;
         end if;

         declare
            Addr : constant String := Trim (S (S'First .. LP - 1));
            Name : constant String := Trim (S (LP + 1 .. RP - 1));
         begin
            At_Pos := Ada.Strings.Fixed.Index (Addr, "@");
            if At_Pos = 0 or else At_Pos = Addr'First or else At_Pos = Addr'Last then
               raise Constraint_Error with "Invalid e-mail address: " & Addr;
            end if;

            return SMTP.E_Mail (Name => Name, Address => Addr);
         end;
      end if;

      At_Pos := Ada.Strings.Fixed.Index (S, "@");
      if At_Pos = 0 or else At_Pos = S'First or else At_Pos = S'Last then
         raise Constraint_Error with "Invalid e-mail address: " & S;
      end if;

      return SMTP.E_Mail (Name => "", Address => S);
   end Parse;

   -----------
   -- Image --
   -----------

   function Image (Answer : Server_Reply) return String is
      Code_Str : constant String := Image (Answer.Code);
      Text     : constant String := To_String (Answer.Reason);
   begin
      if Text'Length = 0 then
         return Code_Str;
      else
         return Code_Str & " " & Text;
      end if;
   end Image;

   ---------
   -- Add --
   ---------

   procedure Add (Answer : Server_Reply; Status : in out SMTP.Status) is
      Line : constant String := Image (Answer);
   begin
      Status.Code := Answer.Code;
      if Status.Reason = Null_Unbounded_String then
         Status.Reason := To_Unbounded_String (Line);
      else
         Append (Status.Reason, ASCII.LF & Line);
      end if;
   end Add;

   ---------------
   -- Set_Reply --
   ---------------

   procedure Set_Reply
     (Code   : Reply_Code;
      Reason : String;
      Reply  : out Server_Reply)
   is
   begin
      Reply.Code     := Code;
      Reply.Reason   := To_Unbounded_String (Reason);
      Reply.Warnings := Null_Unbounded_String;
   end Set_Reply;

   ------------
   -- Set_Ok --
   ------------

   procedure Set_Ok (Status : out SMTP.Status) is
   begin
      Clear (Status);
   end Set_Ok;

   ---------------
   -- Set_Error --
   ---------------

   procedure Set_Error
     (Status : in out SMTP.Status;
      Code   : Reply_Code;
      Reason : String)
   is
   begin
      Status.Code   := Code;
      Status.Reason := To_Unbounded_String (Reason);
   end Set_Error;

   -----------------
   -- Add_Warning --
   -----------------

   procedure Add_Warning
     (Status  : in out SMTP.Status;
      Warning : String)
   is
   begin
      if Status.Warnings = Null_Unbounded_String then
         Status.Warnings := To_Unbounded_String (Warning);
      else
         Append (Status.Warnings, ASCII.LF & Warning);
      end if;
   end Add_Warning;

end SMTP;
