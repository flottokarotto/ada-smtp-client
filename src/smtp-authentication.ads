pragma Ada_2022;

with SMTP.Transport;

package SMTP.Authentication is

   type Credential is abstract tagged private;
   --  Abstract base type for ESMTP authentication mechanisms.

   procedure Before_Send
     (Credential : Authentication.Credential;
      Conn       : in out Transport.Connection;
      Status     : out SMTP.Status) is null;
   --  Perform authentication on Conn before MAIL FROM.

   procedure After_Send
     (Credential : Authentication.Credential;
      Conn       : in out Transport.Connection;
      Status     : out SMTP.Status) is null;
   --  Optional hook executed after QUIT.

   function Image (Info : Credential) return String is abstract;
   --  Encoded authentication payload.

private

   type Credential is abstract tagged null record;

end SMTP.Authentication;
