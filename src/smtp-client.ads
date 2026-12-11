pragma Ada_2022;

package SMTP.Client is

   --  Error handling contract across SMTP.Client:
   --    * Constraint_Error: invalid caller input (empty/malformed address or
   --      domain, forbidden control character, missing recipient, unreadable
   --      attachment/message file, or invalid Base64 payload). Raised before
   --      any network traffic is sent when pre-validatable.
   --    * Server_Error: unrecoverable network, DNS, timeout, TLS handshake/CA
   --      verification, protocol/STARTTLS/AUTH-capability, or plaintext-auth
   --      policy error.
   --    * SMTP.Status (not Is_Ok / Warnings): structured SMTP server reply
   --      rejections (4xx/5xx) reported without raising an exception.

   Server_Error : exception renames SMTP.Server_Error;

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
      return Receiver renames SMTP.Initialize;

   procedure Send
     (Server  : Receiver;
      From    : E_Mail_Data;
      To      : E_Mail_Data;
      Subject : String;
      Message : String;
      Status  : out SMTP.Status;
      CC      : Recipients := No_Recipient;
      BCC     : Recipients := No_Recipient;
      To_All  : Boolean    := True);
   --  Send a plain-text UTF-8 email to a single recipient.

   type Attachment is private;
   --  Either a filesystem attachment or pre-encoded Base64 in-memory data.

   function File (Filename : String) return Attachment;
   --  Attachment backed by a file on disk.

   function Base64_Data (Name, Content : String) return Attachment;
   --  In-memory attachment where Content is already Base64 encoded.

   type Attachment_Set is array (Positive range <>) of Attachment;

   No_Attachment : constant Attachment_Set;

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
      To_All      : Boolean    := True);
   --  Send a MIME multipart/mixed email with attachments to a single recipient.

   type Message_File is new String;

   procedure Send
     (Server   : Receiver;
      From     : E_Mail_Data;
      To       : E_Mail_Data;
      Subject  : String;
      Filename : Message_File;
      Status   : out SMTP.Status;
      CC       : Recipients := No_Recipient;
      BCC      : Recipients := No_Recipient;
      To_All   : Boolean    := True);
   --  Send an email whose body is read from Filename.

   --  Extended multi-recipient overloads

   procedure Send
     (Server  : Receiver;
      From    : E_Mail_Data;
      To      : Recipients;
      Subject : String;
      Message : String;
      Status  : out SMTP.Status;
      CC      : Recipients := No_Recipient;
      BCC     : Recipients := No_Recipient;
      To_All  : Boolean    := True);

   procedure Send
     (Server : Receiver;
      From   : E_Mail_Data;
      To     : Recipients;
      Source : String;
      Status : out SMTP.Status;
      CC     : Recipients := No_Recipient;
      BCC    : Recipients := No_Recipient;
      To_All : Boolean    := True);
   --  Send a pre-composed RFC 5322 message Source verbatim (with CRLF and
   --  dot-stuffing applied).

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
      To_All      : Boolean    := True);

private

   type Attachment_Mode is (File_Mode, Base64_Mode);

   type Attachment (Kind : Attachment_Mode := File_Mode) is record
      Name : Unbounded_String;

      case Kind is
         when File_Mode =>
            null;
         when Base64_Mode =>
            Data : Unbounded_String;
      end case;
   end record;

   No_Attachment : constant Attachment_Set := [];

end SMTP.Client;
