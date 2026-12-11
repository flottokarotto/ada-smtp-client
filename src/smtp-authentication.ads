pragma Ada_2022;

with Ada.Finalization;
with SMTP.Transport;

package SMTP.Authentication is

   type Credential is abstract new Ada.Finalization.Controlled with private;
   --  Abstract base type for ESMTP authentication mechanisms.

   function Mechanism (Info : Credential) return String is ("");
   --  ESMTP AUTH mechanism name advertised in EHLO (e.g. "PLAIN", "LOGIN").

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

   procedure Clear (Info : in out Credential) is null;
   --  Zeroize sensitive credential material in memory.

private

   type Credential is abstract new Ada.Finalization.Controlled with null record;

   procedure Wipe (S : in out String);
   --  Best-effort volatile zeroing of secret string buffers.

end SMTP.Authentication;
