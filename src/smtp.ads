pragma Ada_2022;

private with Ada.Strings.Unbounded;
limited with SMTP.Authentication;

package SMTP is

   Server_Error : exception;
   --  Raised when an unrecoverable transport, TLS, or protocol error occurs

   Reply_Code_Error : exception;
   --  Raised when a reply code is not recognized or invalid

   Default_SMTP_Port       : constant := 25;
   Default_Submission_Port : constant := 587;
   Default_SMTPS_Port      : constant := 465;

   Forever : constant Duration := Duration'Last;

   --------------
   -- Receiver --
   --------------

   type Secure_Connection is (No, TLS, STARTTLS);

   type Family_Type is (Family_Unspec, Family_Inet, Family_Inet6);

   type Receiver is private;
   --  Configuration handle for an SMTP server (the mail receiver).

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
      return Receiver;
   --  Configure an SMTP server target. When Port = 0, selects the standard
   --  port for Security (587 for STARTTLS, 465 for TLS, 25 for No).
   --  Allow_Insecure_Auth must be True to send credentials over Security => No.

   ----------------
   -- Reply_Code --
   ----------------

   type Reply_Code is range 200 .. 599;

   Service_Ready       : constant Reply_Code := 220;
   Service_Closing     : constant Reply_Code := 221;
   Auth_Successful     : constant Reply_Code := 235;
   Requested_Action_Ok : constant Reply_Code := 250;
   Provide_Watchword   : constant Reply_Code := 334;
   Start_Mail_Input    : constant Reply_Code := 354;
   Syntax_Error        : constant Reply_Code := 500;

   function Image (R : Reply_Code) return String;
   --  Returns the 3-digit reply code string.

   function Name (R : Reply_Code) return String;
   --  Returns a descriptive name for known RFC 5321/4954 reply codes, or
   --  raises Reply_Code_Error if unknown.

   function Message (R : Reply_Code) return String;
   --  Returns Image (R) & ' ' & Name (R), falling back to
   --  "Unknown SMTP reply code" for unrecognized codes without raising.

   ------------
   -- Status --
   ------------

   type Status is private;

   function Is_Ok (Status : SMTP.Status) return Boolean with Inline;
   --  True when the operation succeeded (2xx).

   function Status_Message (Status : SMTP.Status) return String;
   --  Error or status message reported by the server.

   function Warnings (Status : SMTP.Status) return String with Inline;
   --  Warnings collected during recipient processing when To_All = False.

   function Status_Code (Status : SMTP.Status) return Reply_Code with Inline;
   --  Reply code returned by the server.

   procedure Clear (Status : in out SMTP.Status) with Inline;
   --  Reset Status to Requested_Action_Ok with empty message and warnings.

   -----------------
   -- E_Mail_Data --
   -----------------

   type E_Mail_Data is private;

   type Address_Mode is (Full, Name, Address);

   function Image
     (E_Mail : E_Mail_Data;
      Mode   : Address_Mode := Full) return String;
   --  Format an email address as "Name <address>" (Full), "Name" (Name),
   --  or "address" (Address).

   function E_Mail (Name : String; Address : String) return E_Mail_Data;
   --  Construct an E_Mail_Data value.

   function Parse (E_Mail : String) return E_Mail_Data;
   --  Parse "Name <address>", "<address>", "address (Name)", or "address".
   --  Raises Constraint_Error if E_Mail cannot be parsed.

   type Recipients is array (Positive range <>) of E_Mail_Data;

   No_Recipient : constant Recipients;

private

   use Ada.Strings.Unbounded;

   type Receiver is record
      Family              : Family_Type := Family_Unspec;
      Name                : Unbounded_String;
      Port                : Natural := Default_Submission_Port;
      Security            : Secure_Connection := STARTTLS;
      Auth                : access constant Authentication.Credential'Class := null;
      Timeout             : Duration := 30.0;
      CA_File             : Unbounded_String;
      Verify_Certificate  : Boolean := True;
      Client_Domain       : Unbounded_String;
      Allow_Insecure_Auth : Boolean := False;
   end record;

   type Status is record
      Code     : Reply_Code := Requested_Action_Ok;
      Reason   : Unbounded_String;
      Warnings : Unbounded_String;
   end record;

   type E_Mail_Data is record
      Name    : Unbounded_String;
      Address : Unbounded_String;
   end record;

   No_Recipient : constant Recipients := [];

   type Server_Reply is new Status;

   function Image (Answer : Server_Reply) return String;

   procedure Add (Answer : Server_Reply; Status : in out SMTP.Status);

   procedure Set_Reply
     (Code   : Reply_Code;
      Reason : String;
      Reply  : out Server_Reply);

   procedure Set_Ok (Status : out SMTP.Status);

   procedure Set_Error
     (Status : in out SMTP.Status;
      Code   : Reply_Code;
      Reason : String);

   procedure Add_Warning
     (Status  : in out SMTP.Status;
      Warning : String);

   function Server_Name (R : Receiver) return String is (To_String (R.Name));
   function Port (R : Receiver) return Natural is (R.Port);
   function Security (R : Receiver) return Secure_Connection is (R.Security);
   function Family (R : Receiver) return Family_Type is (R.Family);
   function Credential
     (R : Receiver) return access constant Authentication.Credential'Class
   is (R.Auth);
   function Timeout (R : Receiver) return Duration is (R.Timeout);
   function CA_File (R : Receiver) return String is (To_String (R.CA_File));
   function Verify_Certificate (R : Receiver) return Boolean is
     (R.Verify_Certificate);
   function Client_Domain (R : Receiver) return String is
     (To_String (R.Client_Domain));
   function Allow_Insecure_Auth (R : Receiver) return Boolean is
     (R.Allow_Insecure_Auth);

   function Has_Control_Char (S : String) return Boolean;
   function Is_Valid_Address (S : String) return Boolean;

end SMTP;
