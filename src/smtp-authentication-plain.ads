pragma Ada_2022;

package SMTP.Authentication.Plain is

   type Credential is new Authentication.Credential with private;
   --  ESMTP AUTH PLAIN (RFC 4616).

   function Initialize (Auth_Cid, Password : String) return Credential;
   --  Create AUTH PLAIN credentials. Neither Auth_Cid nor Password may
   --  contain ASCII.NUL or exceed 255 octets.

   overriding function Mechanism (Info : Credential) return String is ("PLAIN");

   overriding function Image (Info : Credential) return String;
   --  Returns Base64("\0" & Auth_Cid & "\0" & Password).

   overriding procedure Clear (Info : in out Credential);

private

   subtype Octet_255 is String (1 .. 255);

   type Credential is new Authentication.Credential with record
      Auth_Cid : Octet_255 := [others => ' '];
      Last_A   : Natural range 0 .. Octet_255'Last := 0;
      Password : Octet_255 := [others => ' '];
      Last_P   : Natural range 0 .. Octet_255'Last := 0;
   end record;

   overriding procedure Finalize (Info : in out Credential);

   overriding procedure Before_Send
     (Credential : Plain.Credential;
      Conn       : in out Transport.Connection;
      Status     : out SMTP.Status);

end SMTP.Authentication.Plain;
