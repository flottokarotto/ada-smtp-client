pragma Ada_2022;

with Ada.Calendar;
with Ada.Calendar.Formatting;
with Ada.Characters.Handling;
with Ada.Directories;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Strings.Fixed;
with SMTP.Authentication;
with SMTP.Base64;
with SMTP.Transport;

package body SMTP.Client is

   ---------------------------------------------------------------------------
   --  Validation & Formatting Helpers
   ---------------------------------------------------------------------------

   procedure Validate_Header_Value (Label, Value : String) is
   begin
      if SMTP.Has_Control_Char (Value) then
         raise Constraint_Error
           with Label & " contains forbidden control character";
      end if;
   end Validate_Header_Value;

   procedure Validate_Domain (Domain : String) is
   begin
      if Domain'Length = 0 then
         raise Constraint_Error with "Client domain cannot be empty";
      end if;
      for C of Domain loop
         if C <= ' ' or else C = ASCII.DEL or else C in '<' | '>' then
            raise Constraint_Error
              with "Client domain contains forbidden character";
         end if;
      end loop;
   end Validate_Domain;

   procedure Validate_Address (Addr : E_Mail_Data) is
      Email : constant String := Image (Addr, Address);
      Name  : constant String := Image (Addr, SMTP.Name);
   begin
      if not SMTP.Is_Valid_Address (Email) then
         raise Constraint_Error with "Invalid e-mail address: " & Email;
      end if;
      Validate_Header_Value ("E-mail display name", Name);
   end Validate_Address;

   function Contains_Non_ASCII (S : String) return Boolean is
   begin
      for C of S loop
         if Character'Pos (C) > 16#7E# then
            return True;
         end if;
      end loop;
      return False;
   end Contains_Non_ASCII;

   function Is_UTF8_Continuation (C : Character) return Boolean is
     (Character'Pos (C) in 16#80# .. 16#BF#);

   function Encode_RFC2047 (Text : String) return String is
      Max_Chunk : constant := 45;
      Buf       : Unbounded_String;
      Start     : Positive := Text'First;
      Stop      : Natural;
      First     : Boolean := True;
   begin
      if Text'Length = 0 or else not Contains_Non_ASCII (Text) then
         return Text;
      end if;

      while Start <= Text'Last loop
         Stop := Natural'Min (Text'Last, Start + Max_Chunk - 1);
         if Stop < Text'Last then
            while Stop > Start and then Is_UTF8_Continuation (Text (Stop + 1)) loop
               Stop := Stop - 1;
            end loop;
         end if;

         if not First then
            Append (Buf, ASCII.CR & ASCII.LF & ' ');
         end if;
         First := False;
         Append (Buf, "=?UTF-8?B?" & Base64.Encode (Text (Start .. Stop)) & "?=");
         Start := Stop + 1;
      end loop;

      return To_String (Buf);
   end Encode_RFC2047;

   function Format_Header_Address (Addr : E_Mail_Data) return String is
      N : constant String := Image (Addr, SMTP.Name);
      A : constant String := Image (Addr, Address);
   begin
      if N'Length > 0 and then Contains_Non_ASCII (N) then
         return Encode_RFC2047 (N) & " <" & A & ">";
      else
         return Image (Addr, Full);
      end if;
   end Format_Header_Address;

   function Format_Recipient_List (List : Recipients) return String is
      Buf : Unbounded_String;
   begin
      for I in List'Range loop
         if I > List'First then
            Append (Buf, ", ");
         end if;
         Append (Buf, Format_Header_Address (List (I)));
      end loop;
      return To_String (Buf);
   end Format_Recipient_List;

   function Two_Digits (N : Natural) return String is
      D1 : constant Character := Character'Val (Character'Pos ('0') + (N / 10) mod 10);
      D2 : constant Character := Character'Val (Character'Pos ('0') + N mod 10);
   begin
      return D1 & D2;
   end Two_Digits;

   function Four_Digits (N : Natural) return String is
      D1 : constant Character := Character'Val (Character'Pos ('0') + (N / 1000) mod 10);
      D2 : constant Character := Character'Val (Character'Pos ('0') + (N / 100) mod 10);
      D3 : constant Character := Character'Val (Character'Pos ('0') + (N / 10) mod 10);
      D4 : constant Character := Character'Val (Character'Pos ('0') + N mod 10);
   begin
      return D1 & D2 & D3 & D4;
   end Four_Digits;

   function Hex_Byte (B : Natural) return String is
      Hex : constant array (0 .. 15) of Character := "0123456789ABCDEF";
   begin
      return [Hex ((B / 16) mod 16), Hex (B mod 16)];
   end Hex_Byte;

   function ASCII_Fallback_Filename (Name : String) return String is
      Buf : Unbounded_String;
   begin
      for C of Name loop
         declare
            Pos : constant Natural := Character'Pos (C);
         begin
            if Pos in 16#20# .. 16#7E# then
               Append (Buf, C);
            elsif not Is_UTF8_Continuation (C) then
               Append (Buf, '_');
            end if;
         end;
      end loop;
      return To_String (Buf);
   end ASCII_Fallback_Filename;

   function Encode_RFC2231_Value (S : String) return String is
      Buf : Unbounded_String;
   begin
      for C of S loop
         if C in 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9'
               | '!' | '#' | '$' | '&' | '+' | '-' | '.'
               | '^' | '_' | '`' | '|' | '~'
         then
            Append (Buf, C);
         else
            Append (Buf, '%' & Hex_Byte (Character'Pos (C)));
         end if;
      end loop;
      return To_String (Buf);
   end Encode_RFC2231_Value;

   function Needs_Quoted_Printable (Text : String) return Boolean is
      Line_Bytes : Natural := 0;
      I          : Natural := Text'First;
   begin
      while I <= Text'Last loop
         declare
            C : constant Character := Text (I);
         begin
            if C = ASCII.CR then
               if I < Text'Last and then Text (I + 1) = ASCII.LF then
                  I := I + 1;
               end if;
               Line_Bytes := 0;
            elsif C = ASCII.LF then
               Line_Bytes := 0;
            elsif Character'Pos (C) > 16#7E#
              or else (Character'Pos (C) < 16#20# and then C /= ASCII.HT)
            then
               return True;
            else
               Line_Bytes := Line_Bytes + 1;
               if Line_Bytes > 998 then
                  return True;
               end if;
            end if;
         end;
         I := I + 1;
      end loop;
      return False;
   end Needs_Quoted_Printable;

   function Encode_Quoted_Printable (Text : String) return String is
      Out_Buf : Unbounded_String;
      Col     : Natural := 0;
      I       : Natural := Text'First;

      procedure Emit_Token (Tok : String) is
      begin
         if Col + Tok'Length > 75 then
            Append (Out_Buf, '=' & ASCII.CR & ASCII.LF);
            Col := 0;
         end if;
         Append (Out_Buf, Tok);
         Col := Col + Tok'Length;
      end Emit_Token;

      function Is_EOL_At (Pos : Positive) return Boolean is
        (Pos > Text'Last
         or else Text (Pos) = ASCII.CR
         or else Text (Pos) = ASCII.LF);
   begin
      while I <= Text'Last loop
         declare
            C : constant Character := Text (I);
         begin
            if C = ASCII.CR then
               if I < Text'Last and then Text (I + 1) = ASCII.LF then
                  I := I + 1;
               end if;
               Append (Out_Buf, ASCII.CR & ASCII.LF);
               Col := 0;
            elsif C = ASCII.LF then
               Append (Out_Buf, ASCII.CR & ASCII.LF);
               Col := 0;
            elsif C = ' ' or else C = ASCII.HT then
               if Is_EOL_At (I + 1) then
                  Emit_Token ('=' & Hex_Byte (Character'Pos (C)));
               else
                  Emit_Token ([C]);
               end if;
            elsif C = '='
              or else Character'Pos (C) < 16#20#
              or else Character'Pos (C) >= 16#7F#
            then
               Emit_Token ('=' & Hex_Byte (Character'Pos (C)));
            else
               Emit_Token ([C]);
            end if;
         end;
         I := I + 1;
      end loop;
      return To_String (Out_Buf);
   end Encode_Quoted_Printable;

   function Format_RFC5322_Date return String is
      use Ada.Calendar;
      use Ada.Calendar.Formatting;

      function UTC_Day_Of_Week
        (Year  : Year_Number;
         Month : Month_Number;
         Day   : Day_Number) return Day_Name
      is
         Offsets : constant array (Month_Number) of Natural :=
           [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
         YY      : constant Integer :=
           Integer (Year) - (if Month < 3 then 1 else 0);
         W       : constant Integer :=
           (YY + YY / 4 - YY / 100 + YY / 400
            + Offsets (Month) + Integer (Day)) mod 7;
         Map     : constant array (0 .. 6) of Day_Name :=
           [Sunday, Monday, Tuesday, Wednesday, Thursday, Friday, Saturday];
      begin
         return Map (W);
      end UTC_Day_Of_Week;

      Now : constant Time := Clock;
      Y   : Year_Number;
      Mo  : Month_Number;
      D   : Day_Number;
      Hr  : Hour_Number;
      Mn  : Minute_Number;
      Sc  : Second_Number;
      SS  : Second_Duration;
      Dow : Day_Name;

      Day_Names : constant array (Day_Name) of String (1 .. 3) :=
        [Monday    => "Mon",
         Tuesday   => "Tue",
         Wednesday => "Wed",
         Thursday  => "Thu",
         Friday    => "Fri",
         Saturday  => "Sat",
         Sunday    => "Sun"];

      Month_Names : constant array (Month_Number) of String (1 .. 3) :=
        [1  => "Jan", 2  => "Feb", 3  => "Mar", 4  => "Apr",
         5  => "May", 6  => "Jun", 7  => "Jul", 8  => "Aug",
         9  => "Sep", 10 => "Oct", 11 => "Nov", 12 => "Dec"];
   begin
      Split (Now, Y, Mo, D, Hr, Mn, Sc, SS, Time_Zone => 0);  --  adalang-analyzer: ignore Dead_Store -- rationale: stdlib Split requires out Sub_Second, unused in RFC 5322 date
      Dow := UTC_Day_Of_Week (Y, Mo, D);
      return
        Day_Names (Dow) & ", " &
        Two_Digits (Natural (D)) & " " &
        Month_Names (Mo) & " " &
        Four_Digits (Natural (Y)) & " " &
        Two_Digits (Natural (Hr)) & ":" &
        Two_Digits (Natural (Mn)) & ":" &
        Two_Digits (Natural (Sc)) & " +0000";
   end Format_RFC5322_Date;

   function Make_Unique_Token return String is
     (Transport.Random_Hex (16));

   function Read_File_Bytes
     (Path : String) return Ada.Streams.Stream_Element_Array
   is
      use Ada.Streams;
      use Ada.Streams.Stream_IO;
      F    : File_Type;
      Size : Ada.Streams.Stream_IO.Count;
   begin
      begin
         Open (F, In_File, Path);
      exception
         when others =>
            raise Constraint_Error with "Cannot open file: " & Path;
      end;

      Size := Ada.Streams.Stream_IO.Size (F);
      declare
         Buf    : Stream_Element_Array (1 .. Stream_Element_Offset (Size));
         Offset : Stream_Element_Offset := 1;
         Last   : Stream_Element_Offset;
      begin
         while Offset <= Buf'Last loop
            Read (F, Buf (Offset .. Buf'Last), Last);
            if Last < Offset then
               raise Constraint_Error with "Unexpected EOF reading file: " & Path;
            end if;
            Offset := Last + 1;
         end loop;
         Close (F);
         return Buf;
      exception
         when others =>
            if Is_Open (F) then
               Close (F);
            end if;
            raise Constraint_Error with "Failed to read file: " & Path;
      end;
   end Read_File_Bytes;

   function Read_File_Text (Path : String) return String is
      Raw : constant Ada.Streams.Stream_Element_Array := Read_File_Bytes (Path);
      Res : String (1 .. Raw'Length);
      J   : Natural := 1;
   begin
      for B of Raw loop
         Res (J) := Character'Val (B);
         J := J + 1;
      end loop;
      return Res;
   end Read_File_Text;

   function Base_Filename (Path : String) return String is
   begin
      return Ada.Directories.Simple_Name (Path);
   exception
      when others =>
         return Path;
   end Base_Filename;

   function Escape_Quotes (S : String) return String is
      Buf : Unbounded_String;
   begin
      for C of S loop
         if C = '"' or else C = '\' then
            Append (Buf, '\');
         end if;
         Append (Buf, C);
      end loop;
      return To_String (Buf);
   end Escape_Quotes;

   function Validate_And_Normalize_Base64 (B64 : String) return String is
      Buf         : Unbounded_String;
      Col         : Natural := 0;
      Total_Chars : Natural := 0;
      Pad_Count   : Natural := 0;
   begin
      for C of B64 loop
         if C in 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9' | '+' | '/' then
            if Pad_Count > 0 then
               raise Constraint_Error with "Invalid Base64 data: character after padding";
            end if;
            Total_Chars := Total_Chars + 1;
            if Col = 76 then
               Append (Buf, ASCII.CR & ASCII.LF);
               Col := 0;
            end if;
            Append (Buf, C);
            Col := Col + 1;
         elsif C = '=' then
            if Pad_Count >= 2 then
               raise Constraint_Error with "Invalid Base64 data: too many padding bytes";
            end if;
            Pad_Count := Pad_Count + 1;
            Total_Chars := Total_Chars + 1;
            if Col = 76 then
               Append (Buf, ASCII.CR & ASCII.LF);
               Col := 0;
            end if;
            Append (Buf, C);
            Col := Col + 1;
         elsif C not in ASCII.CR | ASCII.LF | ' ' | ASCII.HT then
            raise Constraint_Error with "Invalid Base64 data: illegal character";
         end if;
      end loop;

      if Total_Chars mod 4 /= 0 then
         raise Constraint_Error with "Invalid Base64 data: length not a multiple of 4";
      end if;

      return To_String (Buf);
   end Validate_And_Normalize_Base64;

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

   function Has_Auth_Mechanism (EHLO_Text, Mech : String) return Boolean is
      Upper_Text : constant String := Ada.Characters.Handling.To_Upper (EHLO_Text);
      Upper_Mech : constant String := Ada.Characters.Handling.To_Upper (Mech);
      Pos        : Natural := Upper_Text'First;
      Line_End   : Natural;
   begin
      while Pos <= Upper_Text'Last loop
         Line_End := Ada.Strings.Fixed.Index (Upper_Text (Pos .. Upper_Text'Last), [ASCII.LF]);
         if Line_End = 0 then
            Line_End := Upper_Text'Last;
         else
            Line_End := Line_End - 1;
         end if;

         declare
            Raw_Line : constant String :=
              Ada.Strings.Fixed.Trim (Upper_Text (Pos .. Line_End), Ada.Strings.Both);
            Args_Start : Natural := 0;
         begin
            if Raw_Line'Length >= 5
              and then Raw_Line (Raw_Line'First .. Raw_Line'First + 3) = "AUTH"
              and then Raw_Line (Raw_Line'First + 4) in ' ' | ASCII.HT | '='
            then
               Args_Start := Raw_Line'First + 5;
               while Args_Start <= Raw_Line'Last loop
                  while Args_Start <= Raw_Line'Last
                    and then Raw_Line (Args_Start) in ' ' | ASCII.HT
                  loop
                     Args_Start := Args_Start + 1;
                  end loop;
                  exit when Args_Start > Raw_Line'Last;

                  declare
                     Tok_End : Natural := Args_Start;
                  begin
                     while Tok_End < Raw_Line'Last
                       and then Raw_Line (Tok_End + 1) not in ' ' | ASCII.HT
                     loop
                        Tok_End := Tok_End + 1;
                     end loop;

                     if Raw_Line (Args_Start .. Tok_End) = Upper_Mech then
                        return True;
                     end if;

                     Args_Start := Tok_End + 1;
                  end;
               end loop;
            end if;
         end;

         exit when Line_End >= Upper_Text'Last;
         Pos := Line_End + 2;
      end loop;

      return False;
   end Has_Auth_Mechanism;

   function Canonical_Address (Addr_Str : String) return String is
      At_Pos : constant Natural := Ada.Strings.Fixed.Index (Addr_Str, "@");
   begin
      if At_Pos = 0 or else At_Pos >= Addr_Str'Last then
         return Addr_Str;
      end if;
      return
        Addr_Str (Addr_Str'First .. At_Pos) &
        Ada.Characters.Handling.To_Lower (Addr_Str (At_Pos + 1 .. Addr_Str'Last));
   end Canonical_Address;

   ---------------------------------------------------------------------------
   --  RFC 5321 Section 4.5.2 Dot-Stuffing + CRLF Normalization
   ---------------------------------------------------------------------------

   procedure Send_Dot_Stuffed_Message
     (Conn   : in out Transport.Connection;
      Source : String)
   is
      Out_Buf        : Unbounded_String;
      At_Line_Start  : Boolean := True;
      Ended_With_EOL : Boolean := True;
      I              : Natural := Source'First;

      procedure Flush_Chunk is
      begin
         if Length (Out_Buf) > 0 then
            Transport.Send_Raw (Conn, To_String (Out_Buf));
            Out_Buf := Null_Unbounded_String;
         end if;
      end Flush_Chunk;
   begin
      while I <= Source'Last loop
         declare
            C : constant Character := Source (I);
         begin
            if C = ASCII.CR then
               if I < Source'Last and then Source (I + 1) = ASCII.LF then
                  I := I + 1;
               end if;
               Append (Out_Buf, ASCII.CR & ASCII.LF);
               At_Line_Start := True;
               Ended_With_EOL := True;
            elsif C = ASCII.LF then
               Append (Out_Buf, ASCII.CR & ASCII.LF);
               At_Line_Start := True;
               Ended_With_EOL := True;
            else
               if At_Line_Start and then C = '.' then
                  Append (Out_Buf, '.');
               end if;
               Append (Out_Buf, C);
               At_Line_Start := False;
               Ended_With_EOL := False;
            end if;

            if Length (Out_Buf) >= 16384 then
               Flush_Chunk;
            end if;
         end;
         I := I + 1;
      end loop;

      if not Ended_With_EOL or else Source'Length = 0 then
         Append (Out_Buf, ASCII.CR & ASCII.LF);
      end if;
      Append (Out_Buf, "." & ASCII.CR & ASCII.LF);
      Flush_Chunk;
   end Send_Dot_Stuffed_Message;

   ---------------------------------------------------------------------------
   --  Core SMTP Transaction
   ---------------------------------------------------------------------------

   procedure Read_Server_Reply
     (Conn      : in out Transport.Connection;
      Reply     : out Server_Reply;
      Full_Text : out Unbounded_String)
   is
      Code   : Reply_Code;
      Reason : Unbounded_String;
   begin
      Transport.Read_Reply (Conn, Code, Reason, Full_Text);
      Set_Reply (Code, To_String (Reason), Reply);
   end Read_Server_Reply;

   procedure Read_Server_Reply
     (Conn  : in out Transport.Connection;
      Reply : out Server_Reply)
   is
      Ignored : Unbounded_String;
   begin
      Read_Server_Reply (Conn, Reply, Ignored);
   end Read_Server_Reply;

   procedure Safe_Quit (Conn : in out Transport.Connection) is
      Reply : Server_Reply;
   begin
      if Transport.Is_Connected (Conn) then
         Transport.Send_Line (Conn, "QUIT");
         Read_Server_Reply (Conn, Reply);  --  adalang-analyzer: ignore Dead_Store -- rationale: teardown QUIT reply intentionally discarded
      end if;
   exception
      when others => null;  --  adalang-analyzer: ignore Exception_Swallowed -- rationale: teardown errors must not mask primary transaction result
   end Safe_Quit;

   procedure Send_Raw_Transaction
     (Server : Receiver;
      From   : E_Mail_Data;
      To     : Recipients;
      CC     : Recipients;
      BCC    : Recipients;
      Source : String;
      To_All : Boolean;
      Status : out SMTP.Status)
   is
      Conn           : Transport.Connection;
      Reply          : Server_Reply;
      EHLO_Text      : Unbounded_String;
      Domain         : constant String :=
        (if Client_Domain (Server)'Length > 0
         then Client_Domain (Server)
         else "localhost");
      Accepted_Count : Natural := 0;
      Seen_RCPTs     : Unbounded_String := To_Unbounded_String ([ASCII.LF]);

      procedure Do_RCPT (List : Recipients; Aborted : out Boolean) is
      begin
         Aborted := False;
         for R of List loop
            declare
               Addr_Str : constant String := Image (R, Address);
               Key      : constant String :=
                 ASCII.LF & Canonical_Address (Addr_Str) & ASCII.LF;
            begin
               if Ada.Strings.Fixed.Index (To_String (Seen_RCPTs), Key) = 0 then
                  Append (Seen_RCPTs, Canonical_Address (Addr_Str) & ASCII.LF);
                  Transport.Send_Line (Conn, "RCPT TO:<" & Addr_Str & ">");
                  Read_Server_Reply (Conn, Reply);

                  if Status_Code (SMTP.Status (Reply)) in 250 .. 251 then
                     Accepted_Count := Accepted_Count + 1;
                  else
                     if To_All then
                        Add (Reply, Status);
                        Aborted := True;
                        return;
                     else
                        Add_Warning (Status, Addr_Str & ": " & Image (Reply));
                     end if;
                  end if;
               end if;
            end;
         end loop;
      end Do_RCPT;

      Aborted : Boolean := False;
   begin
      Clear (Status);

      Validate_Domain (Domain);
      Validate_Address (From);
      for R of To loop
         Validate_Address (R);
      end loop;
      for R of CC loop
         Validate_Address (R);
      end loop;
      for R of BCC loop
         Validate_Address (R);
      end loop;

      if To'Length = 0 and then CC'Length = 0 and then BCC'Length = 0 then
         raise Constraint_Error with "At least one recipient (To, CC, or BCC) is required";
      end if;

      if Credential (Server) /= null
        and then Security (Server) = No
        and then not Allow_Insecure_Auth (Server)
      then
         raise Server_Error
           with "Refusing to send authentication credentials over unencrypted connection "
                & "(use STARTTLS/TLS or Allow_Insecure_Auth => True)";
      end if;

      Transport.Connect (Conn, Server);

      --  1. Read server greeting (220)
      Read_Server_Reply (Conn, Reply);
      if Status_Code (SMTP.Status (Reply)) /= Service_Ready then
         Add (Reply, Status);
         Transport.Close (Conn);
         return;
      end if;

      --  2. EHLO (with HELO fallback only on plain unauthenticated connections)
      Transport.Send_Line (Conn, "EHLO " & Domain);
      Read_Server_Reply (Conn, Reply, EHLO_Text);

      if (Status_Code (SMTP.Status (Reply)) = Syntax_Error
          or else Status_Code (SMTP.Status (Reply)) = 502)
        and then Security (Server) = No
        and then Credential (Server) = null
      then
         Transport.Send_Line (Conn, "HELO " & Domain);
         Read_Server_Reply (Conn, Reply, EHLO_Text);
      end if;

      if Status_Code (SMTP.Status (Reply)) /= Requested_Action_Ok then
         Add (Reply, Status);
         Safe_Quit (Conn);
         Transport.Close (Conn);
         return;
      end if;

      --  3. STARTTLS upgrade (RFC 3207)
      if Security (Server) = STARTTLS then
         if not Has_Capability (To_String (EHLO_Text), "STARTTLS") then
            Transport.Close (Conn);
            raise Server_Error with "SMTP server does not advertise STARTTLS";
         end if;

         Transport.Send_Line (Conn, "STARTTLS");
         Read_Server_Reply (Conn, Reply);
         if Status_Code (SMTP.Status (Reply)) /= Service_Ready then
            Transport.Close (Conn);
            raise Server_Error with "STARTTLS rejected: " & Image (Reply);
         end if;

         Transport.Start_TLS (Conn, Server);

         --  RFC 3207 4.2: Must re-issue EHLO after TLS negotiation
         Transport.Send_Line (Conn, "EHLO " & Domain);
         Read_Server_Reply (Conn, Reply, EHLO_Text);
         if Status_Code (SMTP.Status (Reply)) /= Requested_Action_Ok then
            Add (Reply, Status);
            Safe_Quit (Conn);
            Transport.Close (Conn);
            return;
         end if;
      end if;

      --  4. Authentication (if configured)
      if Credential (Server) /= null then
         declare
            Mech        : constant String :=
              Authentication.Mechanism (Credential (Server).all);
            Auth_Status : SMTP.Status;
         begin
            if Mech'Length > 0
              and then not Has_Auth_Mechanism (To_String (EHLO_Text), Mech)
            then
               Safe_Quit (Conn);
               Transport.Close (Conn);
               raise Server_Error
                 with "SMTP server does not advertise AUTH " & Mech;
            end if;

            Authentication.Before_Send (Credential (Server).all, Conn, Auth_Status);
            if not Is_Ok (Auth_Status) then
               Status := Auth_Status;
               Safe_Quit (Conn);
               Transport.Close (Conn);
               return;
            end if;
         end;
      end if;

      --  5. MAIL FROM
      Transport.Send_Line (Conn, "MAIL FROM:<" & Image (From, Address) & ">");
      Read_Server_Reply (Conn, Reply);
      if Status_Code (SMTP.Status (Reply)) /= Requested_Action_Ok then
         Add (Reply, Status);
         Safe_Quit (Conn);
         Transport.Close (Conn);
         return;
      end if;

      --  6. RCPT TO for To, CC, and BCC
      Do_RCPT (To, Aborted);
      if Aborted then
         Safe_Quit (Conn);
         Transport.Close (Conn);
         return;
      end if;

      Do_RCPT (CC, Aborted);
      if Aborted then
         Safe_Quit (Conn);
         Transport.Close (Conn);
         return;
      end if;

      Do_RCPT (BCC, Aborted);
      if Aborted then
         Safe_Quit (Conn);
         Transport.Close (Conn);
         return;
      end if;

      if Accepted_Count = 0 then
         Set_Error (Status, 554, "No recipients accepted");
         Safe_Quit (Conn);
         Transport.Close (Conn);
         return;
      end if;

      --  7. DATA
      Transport.Send_Line (Conn, "DATA");
      Read_Server_Reply (Conn, Reply);
      if Status_Code (SMTP.Status (Reply)) /= Start_Mail_Input then
         Add (Reply, Status);
         Safe_Quit (Conn);
         Transport.Close (Conn);
         return;
      end if;

      Send_Dot_Stuffed_Message (Conn, Source);

      Read_Server_Reply (Conn, Reply);
      Add (Reply, Status);

      --  8. QUIT & cleanup
      Safe_Quit (Conn);

      if Credential (Server) /= null then
         declare
            After_Status : SMTP.Status;
         begin
            Authentication.After_Send (Credential (Server).all, Conn, After_Status);  --  adalang-analyzer: ignore Dead_Store -- rationale: post-send hook requires out Status, mail already accepted
         exception
            when others => null;  --  adalang-analyzer: ignore Exception_Swallowed -- rationale: post-send cleanup errors must not fail an accepted mail
         end;
      end if;

      Transport.Close (Conn);
   exception
      when others =>
         Transport.Close (Conn);
         raise;
   end Send_Raw_Transaction;

   ---------------------------------------------------------------------------
   --  RFC 5322 / MIME Composition
   ---------------------------------------------------------------------------

   function Compose_Headers
     (Server  : Receiver;
      From    : E_Mail_Data;
      To      : Recipients;
      CC      : Recipients;
      Subject : String) return Unbounded_String
   is
      Domain : constant String :=
        (if Client_Domain (Server)'Length > 0
         then Client_Domain (Server)
         else "localhost");
      Hdr    : Unbounded_String;
   begin
      Validate_Header_Value ("Subject", Subject);
      Validate_Domain (Domain);

      Append (Hdr, "Date: " & Format_RFC5322_Date & ASCII.CR & ASCII.LF);
      Append (Hdr, "From: " & Format_Header_Address (From) & ASCII.CR & ASCII.LF);
      if To'Length > 0 then
         Append (Hdr, "To: " & Format_Recipient_List (To) & ASCII.CR & ASCII.LF);
      end if;
      if CC'Length > 0 then
         Append (Hdr, "Cc: " & Format_Recipient_List (CC) & ASCII.CR & ASCII.LF);
      end if;
      Append (Hdr, "Subject: " & Encode_RFC2047 (Subject) & ASCII.CR & ASCII.LF);
      Append
        (Hdr,
         "Message-ID: <" & Make_Unique_Token & "@" & Domain & ">" &
         ASCII.CR & ASCII.LF);
      Append (Hdr, "MIME-Version: 1.0" & ASCII.CR & ASCII.LF);
      return Hdr;
   end Compose_Headers;

   function Compose_Plain_Email
     (Server  : Receiver;
      From    : E_Mail_Data;
      To      : Recipients;
      CC      : Recipients;
      Subject : String;
      Body_Text : String) return String
   is
      Msg : Unbounded_String := Compose_Headers (Server, From, To, CC, Subject);
   begin
      Append (Msg, "Content-Type: text/plain; charset=UTF-8" & ASCII.CR & ASCII.LF);
      if Needs_Quoted_Printable (Body_Text) then
         Append (Msg, "Content-Transfer-Encoding: quoted-printable" & ASCII.CR & ASCII.LF);
         Append (Msg, ASCII.CR & ASCII.LF);
         Append (Msg, Encode_Quoted_Printable (Body_Text));
      else
         Append (Msg, "Content-Transfer-Encoding: 7bit" & ASCII.CR & ASCII.LF);
         Append (Msg, ASCII.CR & ASCII.LF);
         Append (Msg, Body_Text);
      end if;
      return To_String (Msg);
   end Compose_Plain_Email;

   function Compose_Multipart_Email
     (Server      : Receiver;
      From        : E_Mail_Data;
      To          : Recipients;
      CC          : Recipients;
      Subject     : String;
      Body_Text   : String;
      Attachments : Attachment_Set) return String
   is
      Boundary : constant String := "----=_SMTP_Ada_" & Make_Unique_Token;
      Msg      : Unbounded_String := Compose_Headers (Server, From, To, CC, Subject);
   begin
      --  Pre-validate & pre-read all attachment files before opening network
      --  connection, so missing files raise Constraint_Error immediately.
      declare
         type Encoded_Part is record
            Filename : Unbounded_String;
            B64_Data : Unbounded_String;
         end record;
         Parts : array (Attachments'Range) of Encoded_Part;
      begin
         for I in Attachments'Range loop
            declare
               Raw_Name : constant String := To_String (Attachments (I).Name);
            begin
               Validate_Header_Value ("Attachment name", Raw_Name);
               case Attachments (I).Kind is
                  when File_Mode =>
                     declare
                        Bytes : constant Ada.Streams.Stream_Element_Array :=
                          Read_File_Bytes (Raw_Name);
                        Disp_Name : constant String := Base_Filename (Raw_Name);
                     begin
                        Validate_Header_Value ("Attachment filename", Disp_Name);
                        Parts (I).Filename := To_Unbounded_String (Disp_Name);
                        Parts (I).B64_Data :=
                          To_Unbounded_String (Base64.Encode_MIME (Bytes));
                     end;
                  when Base64_Mode =>
                     declare
                        Disp_Name : constant String := Base_Filename (Raw_Name);
                     begin
                        Validate_Header_Value ("Attachment filename", Disp_Name);
                        Parts (I).Filename := To_Unbounded_String (Disp_Name);
                        Parts (I).B64_Data :=
                          To_Unbounded_String
                            (Validate_And_Normalize_Base64
                               (To_String (Attachments (I).Data)));
                     end;
               end case;
            end;
         end loop;

         Append
           (Msg,
            "Content-Type: multipart/mixed; boundary=""" & Boundary & """" &
            ASCII.CR & ASCII.LF);
         Append (Msg, ASCII.CR & ASCII.LF);
         Append (Msg, "This is a multi-part message in MIME format." & ASCII.CR & ASCII.LF);

         --  Text part
         Append (Msg, "--" & Boundary & ASCII.CR & ASCII.LF);
         Append (Msg, "Content-Type: text/plain; charset=UTF-8" & ASCII.CR & ASCII.LF);
         if Needs_Quoted_Printable (Body_Text) then
            Append (Msg, "Content-Transfer-Encoding: quoted-printable" & ASCII.CR & ASCII.LF);
            Append (Msg, ASCII.CR & ASCII.LF);
            Append (Msg, Encode_Quoted_Printable (Body_Text));
         else
            Append (Msg, "Content-Transfer-Encoding: 7bit" & ASCII.CR & ASCII.LF);
            Append (Msg, ASCII.CR & ASCII.LF);
            Append (Msg, Body_Text);
         end if;
         Append (Msg, ASCII.CR & ASCII.LF);

         --  Attachment parts
         for I in Parts'Range loop
            declare
               Raw_Part_Name : constant String := To_String (Parts (I).Filename);
               Esc_Name      : constant String :=
                 Escape_Quotes (ASCII_Fallback_Filename (Raw_Part_Name));
               Non_ASCII     : constant Boolean := Contains_Non_ASCII (Raw_Part_Name);
               Enc_2231      : constant String :=
                 (if Non_ASCII then Encode_RFC2231_Value (Raw_Part_Name) else "");
            begin
               Append (Msg, "--" & Boundary & ASCII.CR & ASCII.LF);
               if Non_ASCII then
                  Append
                    (Msg,
                     "Content-Type: application/octet-stream; name*=UTF-8''" &
                     Enc_2231 & "; name=""" & Esc_Name & """" & ASCII.CR & ASCII.LF);
               else
                  Append
                    (Msg,
                     "Content-Type: application/octet-stream; name=""" &
                     Esc_Name & """" & ASCII.CR & ASCII.LF);
               end if;
               Append (Msg, "Content-Transfer-Encoding: base64" & ASCII.CR & ASCII.LF);
               if Non_ASCII then
                  Append
                    (Msg,
                     "Content-Disposition: attachment; filename*=UTF-8''" &
                     Enc_2231 & "; filename=""" & Esc_Name & """" & ASCII.CR & ASCII.LF);
               else
                  Append
                    (Msg,
                     "Content-Disposition: attachment; filename=""" &
                     Esc_Name & """" & ASCII.CR & ASCII.LF);
               end if;
               Append (Msg, ASCII.CR & ASCII.LF);
               Append (Msg, To_String (Parts (I).B64_Data));
               Append (Msg, ASCII.CR & ASCII.LF);
            end;
         end loop;

         Append (Msg, "--" & Boundary & "--" & ASCII.CR & ASCII.LF);
         return To_String (Msg);
      end;
   end Compose_Multipart_Email;

   ---------------------------------------------------------------------------
   --  Public Client API
   ---------------------------------------------------------------------------

   ----------
   -- File --
   ----------

   function File (Filename : String) return Attachment is
   begin
      if Filename'Length = 0 then
         raise Constraint_Error with "Attachment filename cannot be empty";
      end if;
      return (Kind => File_Mode, Name => To_Unbounded_String (Filename));
   end File;

   -----------------
   -- Base64_Data --
   -----------------

   function Base64_Data (Name, Content : String) return Attachment is
      Normalized : constant String := Validate_And_Normalize_Base64 (Content);
   begin
      if Name'Length = 0 then
         raise Constraint_Error with "Attachment name cannot be empty";
      end if;
      Validate_Header_Value ("Attachment name", Name);
      return
        (Kind => Base64_Mode,
         Name => To_Unbounded_String (Name),
         Data => To_Unbounded_String (Normalized));
   end Base64_Data;

   ----------
   -- Send --
   ----------

   procedure Send
     (Server  : Receiver;
      From    : E_Mail_Data;
      To      : E_Mail_Data;
      Subject : String;
      Message : String;
      Status  : out SMTP.Status;
      CC      : Recipients := No_Recipient;
      BCC     : Recipients := No_Recipient;
      To_All  : Boolean    := True)
   is
   begin
      Send
        (Server  => Server,
         From    => From,
         To      => Recipients'[1 => To],
         Subject => Subject,
         Message => Message,
         Status  => Status,
         CC      => CC,
         BCC     => BCC,
         To_All  => To_All);
   end Send;

   ----------
   -- Send --
   ----------

   procedure Send
     (Server      : Receiver;
      From        : E_Mail_Data;
      To          : E_Mail_Data;
      Subject     : String;
      Message     : String := "";
      Attachments : Attachment_Set;
      Status      : out SMTP.Status;
      CC          : Recipients := No_Recipient;
      BCC         : Recipients := No_Recipient;
      To_All      : Boolean    := True)
   is
   begin
      Send
        (Server      => Server,
         From        => From,
         To          => Recipients'[1 => To],
         Subject     => Subject,
         Message     => Message,
         Attachments => Attachments,
         Status      => Status,
         CC          => CC,
         BCC         => BCC,
         To_All      => To_All);
   end Send;

   ----------
   -- Send --
   ----------

   procedure Send
     (Server   : Receiver;
      From     : E_Mail_Data;
      To       : E_Mail_Data;
      Subject  : String;
      Filename : Message_File;
      Status   : out SMTP.Status;
      CC       : Recipients := No_Recipient;
      BCC      : Recipients := No_Recipient;
      To_All   : Boolean    := True)
   is
      Body_Text : constant String := Read_File_Text (String (Filename));
   begin
      Send
        (Server  => Server,
         From    => From,
         To      => Recipients'[1 => To],
         Subject => Subject,
         Message => Body_Text,
         Status  => Status,
         CC      => CC,
         BCC     => BCC,
         To_All  => To_All);
   end Send;

   ----------
   -- Send --
   ----------

   procedure Send
     (Server  : Receiver;
      From    : E_Mail_Data;
      To      : Recipients;
      Subject : String;
      Message : String;
      Status  : out SMTP.Status;
      CC      : Recipients := No_Recipient;
      BCC     : Recipients := No_Recipient;
      To_All  : Boolean    := True)
   is
   begin
      Send_Raw_Transaction
        (Server => Server,
         From   => From,
         To     => To,
         CC     => CC,
         BCC    => BCC,
         Source => Compose_Plain_Email (Server, From, To, CC, Subject, Message),
         To_All => To_All,
         Status => Status);
   end Send;

   ----------
   -- Send --
   ----------

   procedure Send
     (Server : Receiver;
      From   : E_Mail_Data;
      To     : Recipients;
      Source : String;
      Status : out SMTP.Status;
      CC     : Recipients := No_Recipient;
      BCC    : Recipients := No_Recipient;
      To_All : Boolean    := True)
   is
   begin
      Send_Raw_Transaction
        (Server => Server,
         From   => From,
         To     => To,
         CC     => CC,
         BCC    => BCC,
         Source => Source,
         To_All => To_All,
         Status => Status);
   end Send;

   ----------
   -- Send --
   ----------

   procedure Send
     (Server      : Receiver;
      From        : E_Mail_Data;
      To          : Recipients;
      Subject     : String;
      Message     : String := "";
      Attachments : Attachment_Set;
      Status      : out SMTP.Status;
      CC          : Recipients := No_Recipient;
      BCC         : Recipients := No_Recipient;
      To_All      : Boolean    := True)
   is
   begin
      if Attachments'Length = 0 then
         Send
           (Server  => Server,
            From    => From,
            To      => To,
            Subject => Subject,
            Message => Message,
            Status  => Status,
            CC      => CC,
            BCC     => BCC,
            To_All  => To_All);
      else
         declare
            Source : constant String :=
              Compose_Multipart_Email
                (Server, From, To, CC, Subject, Message, Attachments);
         begin
            Send_Raw_Transaction
              (Server => Server,
               From   => From,
               To     => To,
               CC     => CC,
               BCC    => BCC,
               Source => Source,
               To_All => To_All,
               Status => Status);
         end;
      end if;
   end Send;

end SMTP.Client;
