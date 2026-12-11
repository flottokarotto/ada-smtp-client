pragma Ada_2022;

package SMTP.Authentication.Login is

   type Credential is new Authentication.Credential with private;
   --  ESMTP AUTH LOGIN.

   function Initialize (Username, Password : String) return Credential;
   --  Create AUTH LOGIN credentials. Neither Username nor Password may
   --  exceed 255 octets.

   overriding function Mechanism (Info : Credential) return String is ("LOGIN");

   overriding function Image (Info : Credential) return String;
   --  Returns Base64(Username).

   overriding procedure Clear (Info : in out Credential);

private

   subtype Octet_255 is String (1 .. 255);

   type Credential is new Authentication.Credential with record
      Username : Octet_255 := [others => ' '];
      Last_U   : Natural range 0 .. Octet_255'Last := 0;
      Password : Octet_255 := [others => ' '];
      Last_P   : Natural range 0 .. Octet_255'Last := 0;
   end record;

   overriding procedure Finalize (Info : in out Credential);

   overriding procedure Before_Send
     (Credential : Login.Credential;
      Conn       : in out Transport.Connection;
      Status     : out SMTP.Status);

end SMTP.Authentication.Login;
