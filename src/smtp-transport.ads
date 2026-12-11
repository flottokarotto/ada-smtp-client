pragma Ada_2022;

with Ada.Finalization;
with Ada.Strings.Unbounded;

private with GNAT.Sockets;
private with SPARKTLS;

package SMTP.Transport is

   type Connection is limited new Ada.Finalization.Limited_Controlled with private;

   procedure Connect
     (Conn   : in out Connection;
      Server : Receiver);
   --  Open TCP connection to Server, and immediately negotiate TLS if
   --  Server's security mode is TLS (implicit SMTPS).

   procedure Start_TLS
     (Conn   : in out Connection;
      Server : Receiver);
   --  Upgrade an active plaintext connection to TLS via SPARKTLS.

   function Is_Connected (Conn : Connection) return Boolean;
   function Is_TLS_Active (Conn : Connection) return Boolean;

   procedure Send_Line
     (Conn : in out Connection;
      Line : String);
   --  Send Line followed by CRLF.

   procedure Send_Raw
     (Conn : in out Connection;
      Data : String);
   --  Send raw bytes over the active transport (plain or TLS).

   procedure Read_Reply
     (Conn      : in out Connection;
      Code      : out Reply_Code;
      Reason    : out Ada.Strings.Unbounded.Unbounded_String;
      Full_Text : out Ada.Strings.Unbounded.Unbounded_String);
   --  Read a single-line or multi-line SMTP server reply (RFC 5321 4.2).
   --  Reason receives the final line's text; Full_Text receives all
   --  response text lines separated by LF.

   procedure Read_Reply
     (Conn   : in out Connection;
      Code   : out Reply_Code;
      Reason : out Ada.Strings.Unbounded.Unbounded_String);

   procedure Close (Conn : in out Connection);
   --  Cleanly close TLS (send close_notify) and the underlying socket.

   function Random_Hex (Byte_Count : Positive) return String;
   --  Generate Byte_Count cryptographic random bytes via SPARKTLS.RBG and
   --  return them as 2 * Byte_Count lowercase hexadecimal characters.

private

   type Client_Session_Access is access SPARKTLS.Client_Session;
   type Handshake_Pool_Access is access SPARKTLS.Handshake_Pool;
   type Trust_Store_Access is access SPARKTLS.Trust_Store;

   Plain_Buf_Capacity : constant := 32768;

   type Connection is limited new Ada.Finalization.Limited_Controlled with record
      Connected    : Boolean := False;
      TLS_Active   : Boolean := False;
      Sock         : GNAT.Sockets.Socket_Type := GNAT.Sockets.No_Socket;
      TLS_Sess     : Client_Session_Access := null;
      TLS_Pool     : Handshake_Pool_Access := null;
      Custom_Roots : Trust_Store_Access := null;
      Plain_Buf    : String (1 .. Plain_Buf_Capacity) := [others => ' '];
      Plain_Pos    : Natural := 1;
      Plain_Len    : Natural := 0;
   end record;

   overriding procedure Finalize (Conn : in out Connection);

end SMTP.Transport;
