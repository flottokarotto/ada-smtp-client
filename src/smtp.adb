pragma Ada_2022;

with Ada.Strings;
with Ada.Strings.Fixed;

package body SMTP is

   function Trim (S : String) return String is
     (Ada.Strings.Fixed.Trim (S, Ada.Strings.Both));

   function Has_Control_Char (S : String) return Boolean is
   begin
      for C of S loop
         if C < ' ' or else C = ASCII.DEL then
            return True;
         end if;
      end loop;
      return False;
   end Has_Control_Char;

   function Is_Valid_Address (S : String) return Boolean is
      At_Count : Natural := 0;
      At_Pos   : Natural := 0;
   begin
      if S'Length = 0 then
         return False;
      end if;
      for I in S'Range loop
         declare
            C : constant Character := S (I);
         begin
            if C <= ' ' or else C = ASCII.DEL
              or else C in '<' | '>' | '(' | ')' | ',' | ';' | '"' | '\'
            then
               return False;
            end if;
            if C = '@' then
               At_Count := At_Count + 1;
               At_Pos   := I;
            end if;
         end;
      end loop;
      return At_Count = 1 and then At_Pos > S'First and then At_Pos < S'Last;
   end Is_Valid_Address;

   function Needs_Quoting (Name : String) return Boolean is
   begin
      for C of Name loop
         if C in '"' | '\' | ',' | ';' | ':' | '<' | '>' | '(' | ')'
               | '[' | ']' | '@' | '.'
         then
            return True;
         end if;
      end loop;
      return False;
   end Needs_Quoting;

   function Quote_Display_Name (Name : String) return String is
      Buf : Unbounded_String;
   begin
      Append (Buf, '"');
      for C of Name loop
         if C = '"' or else C = '\' then
            Append (Buf, '\');
         end if;
         Append (Buf, C);
      end loop;
      Append (Buf, '"');
      return To_String (Buf);
   end Quote_Display_Name;

   function Unquote_Display_Name (Raw_Name : String) return String is
   begin
      if Raw_Name'Length >= 2
        and then Raw_Name (Raw_Name'First) = '"'
        and then Raw_Name (Raw_Name'Last) = '"'
      then
         declare
            Inner : constant String :=
              Raw_Name (Raw_Name'First + 1 .. Raw_Name'Last - 1);
            Buf   : Unbounded_String;
            I     : Natural := Inner'First;
         begin
            while I <= Inner'Last loop
               if Inner (I) = '\' and then I < Inner'Last then
                  I := I + 1;
               end if;
               Append (Buf, Inner (I));
               I := I + 1;
            end loop;
            return Trim (To_String (Buf));
         end;
      else
         return Raw_Name;
      end if;
   end Unquote_Display_Name;

   ----------------
   -- Initialize --
   ----------------

   function Initialize
     (Server_Name         : String;
      Port                : Natural := 0;
      Security            : Secure_Connection := STARTTLS;
      Family              : Family_Type := Family_Unspec;
      Credential          : access constant Authentication.Credential'Class := null;
      Timeout             : Duration := 30.0;
      CA_File             : String := "";
      Verify_Certificate  : Boolean := True;
      Client_Domain       : String := "";
      Allow_Insecure_Auth : Boolean := False)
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
        (Family              => Family,
         Name                => To_Unbounded_String (Server_Name),
         Port                => Effective_Port,
         Security            => Security,
         Auth                => Credential,
         Timeout             => Timeout,
         CA_File             => To_Unbounded_String (CA_File),
         Verify_Certificate  => Verify_Certificate,
         Client_Domain       => To_Unbounded_String (Client_Domain),
         Allow_Insecure_Auth => Allow_Insecure_Auth);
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
   begin
      return Image (R) & ' ' & Name (R);
   exception
      when Reply_Code_Error =>
         return Image (R) & " Unknown SMTP reply code";
   end Message;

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
            elsif Needs_Quoting (N) then
               return Quote_Display_Name (N) & " <" & A & ">";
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
      if not Is_Valid_Address (Clean_Addr) then
         raise Constraint_Error with "Invalid e-mail address: " & Clean_Addr;
      end if;
      if Has_Control_Char (Clean_Name) then
         raise Constraint_Error with "E-mail display name contains forbidden control character";
      end if;
      return
        (Name    => To_Unbounded_String (Clean_Name),
         Address => To_Unbounded_String (Clean_Addr));
   end E_Mail;

   -----------
   -- Parse --
   -----------

   function Parse (E_Mail : String) return E_Mail_Data is
      S  : constant String := Trim (E_Mail);
      LT : Natural;
      GT : Natural;
      LP : Natural;
      RP : Natural;
   begin
      if S'Length = 0 then
         raise Constraint_Error with "Empty e-mail address";
      end if;
      if Has_Control_Char (S) then
         raise Constraint_Error with "E-mail contains forbidden control character";
      end if;

      LT := Ada.Strings.Fixed.Index (S, "<", Going => Ada.Strings.Backward);
      GT := Ada.Strings.Fixed.Index (S, ">", Going => Ada.Strings.Backward);

      if LT > 0 or else GT > 0 then
         if LT = 0 or else GT /= S'Last or else GT <= LT + 1 then
            raise Constraint_Error with "Invalid angle-bracket e-mail: " & S;
         end if;

         declare
            Addr     : constant String := Trim (S (LT + 1 .. GT - 1));
            Raw_Name : constant String := Trim (S (S'First .. LT - 1));
            Name     : constant String := Unquote_Display_Name (Raw_Name);
         begin
            return SMTP.E_Mail (Name => Name, Address => Addr);
         end;
      end if;

      LP := Ada.Strings.Fixed.Index (S, "(");
      RP := Ada.Strings.Fixed.Index (S, ")", Going => Ada.Strings.Backward);

      if LP > 0 or else RP > 0 then
         if LP = 0 or else RP /= S'Last or else RP <= LP then
            raise Constraint_Error with "Invalid parenthesized e-mail: " & S;
         end if;

         declare
            Addr : constant String := Trim (S (S'First .. LP - 1));
            Name : constant String := Trim (S (LP + 1 .. RP - 1));
         begin
            return SMTP.E_Mail (Name => Name, Address => Addr);
         end;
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
