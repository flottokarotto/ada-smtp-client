pragma Ada_2022;

with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with SMTP.Base64;

package body SMTP.Authentication.Plain is

   ----------------
   -- Initialize --
   ----------------

   function Initialize (Auth_Cid, Password : String) return Credential is
   begin
      if Auth_Cid'Length > Octet_255'Last then
         raise Constraint_Error with "Auth_Cid exceeds 255 octets";
      end if;
      if Password'Length > Octet_255'Last then
         raise Constraint_Error with "Password exceeds 255 octets";
      end if;
      if Ada.Strings.Fixed.Index (Auth_Cid, [1 => ASCII.NUL]) > 0
        or else Ada.Strings.Fixed.Index (Password, [1 => ASCII.NUL]) > 0
      then
         raise Constraint_Error with "Credentials cannot contain NUL";
      end if;

      return Result : Credential do
         Result.Last_A := Auth_Cid'Length;
         if Result.Last_A > 0 then
            Result.Auth_Cid (1 .. Result.Last_A) := Auth_Cid;
         end if;

         Result.Last_P := Password'Length;
         if Result.Last_P > 0 then
            Result.Password (1 .. Result.Last_P) := Password;
         end if;
      end return;
   end Initialize;

   -----------
   -- Image --
   -----------

   overriding function Image (Info : Credential) return String is
      Raw : String :=
        ASCII.NUL & Info.Auth_Cid (1 .. Info.Last_A) &
        ASCII.NUL & Info.Password (1 .. Info.Last_P);
   begin
      return Enc : constant String := Base64.Encode (Raw) do
         Wipe (Raw);
      end return;
   end Image;

   -----------
   -- Clear --
   -----------

   overriding procedure Clear (Info : in out Credential) is
   begin
      Wipe (Info.Auth_Cid);
      Wipe (Info.Password);
      Info.Last_A := 0;
      Info.Last_P := 0;
   end Clear;

   --------------
   -- Finalize --
   --------------

   overriding procedure Finalize (Info : in out Credential) is
   begin
      Clear (Info);
   end Finalize;

   -----------------
   -- Before_Send --
   -----------------

   overriding procedure Before_Send
     (Credential : Plain.Credential;
      Conn       : in out Transport.Connection;
      Status     : out SMTP.Status)
   is
      Code    : Reply_Code;
      Reason  : Ada.Strings.Unbounded.Unbounded_String;
      Reply   : Server_Reply;
      Payload : String := Image (Credential);
   begin
      Clear (Status);
      begin
         Transport.Send_Line (Conn, "AUTH PLAIN " & Payload);
         Transport.Read_Reply (Conn, Code, Reason);

         if Code = Provide_Watchword then
            Transport.Send_Line (Conn, Payload);
            Transport.Read_Reply (Conn, Code, Reason);
         end if;
      exception
         when others =>
            Wipe (Payload);
            raise;
      end;
      Wipe (Payload);

      if Code = Auth_Successful then
         Set_Ok (Status);
      else
         Set_Reply (Code, Ada.Strings.Unbounded.To_String (Reason), Reply);
         Add (Reply, Status);
      end if;
   end Before_Send;

end SMTP.Authentication.Plain;
