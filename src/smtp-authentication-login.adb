pragma Ada_2022;

with Ada.Strings.Unbounded;
with SMTP.Base64;

package body SMTP.Authentication.Login is

   ----------------
   -- Initialize --
   ----------------

   function Initialize (Username, Password : String) return Credential is
      Result : Credential;
   begin
      if Username'Length > Octet_255'Last then
         raise Constraint_Error with "Username exceeds 255 octets";
      end if;
      if Password'Length > Octet_255'Last then
         raise Constraint_Error with "Password exceeds 255 octets";
      end if;

      Result.Last_U := Username'Length;
      if Result.Last_U > 0 then
         Result.Username (1 .. Result.Last_U) := Username;
      end if;

      Result.Last_P := Password'Length;
      if Result.Last_P > 0 then
         Result.Password (1 .. Result.Last_P) := Password;
      end if;

      return Result;
   end Initialize;

   -----------
   -- Image --
   -----------

   overriding function Image (Info : Credential) return String is
   begin
      return Base64.Encode (Info.Username (1 .. Info.Last_U));
   end Image;

   -----------------
   -- Before_Send --
   -----------------

   overriding procedure Before_Send
     (Credential : Login.Credential;
      Conn       : in out Transport.Connection;
      Status     : out SMTP.Status)
   is
      Code   : Reply_Code;
      Reason : Ada.Strings.Unbounded.Unbounded_String;
      Reply  : Server_Reply;
   begin
      Clear (Status);
      Transport.Send_Line (Conn, "AUTH LOGIN");
      Transport.Read_Reply (Conn, Code, Reason);

      if Code /= Provide_Watchword then
         Set_Reply (Code, Ada.Strings.Unbounded.To_String (Reason), Reply);
         Add (Reply, Status);
         return;
      end if;

      Transport.Send_Line
        (Conn, Base64.Encode (Credential.Username (1 .. Credential.Last_U)));
      Transport.Read_Reply (Conn, Code, Reason);

      if Code /= Provide_Watchword then
         Set_Reply (Code, Ada.Strings.Unbounded.To_String (Reason), Reply);
         Add (Reply, Status);
         return;
      end if;

      Transport.Send_Line
        (Conn, Base64.Encode (Credential.Password (1 .. Credential.Last_P)));
      Transport.Read_Reply (Conn, Code, Reason);

      if Code = Auth_Successful then
         Set_Ok (Status);
      else
         Set_Reply (Code, Ada.Strings.Unbounded.To_String (Reason), Reply);
         Add (Reply, Status);
      end if;
   end Before_Send;

end SMTP.Authentication.Login;
