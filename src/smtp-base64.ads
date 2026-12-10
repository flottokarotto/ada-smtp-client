pragma Ada_2022;

with Ada.Streams;

package SMTP.Base64 is

   function Encode (Data : String) return String;
   --  Encode raw octets in Data into RFC 4648 Base64 without line breaks.

   function Encode (Data : Ada.Streams.Stream_Element_Array) return String;
   --  Encode Stream_Element_Array into RFC 4648 Base64 without line breaks.

   function Encode_MIME (Data : Ada.Streams.Stream_Element_Array) return String;
   --  Encode Stream_Element_Array into RFC 2045 Base64 wrapped at 76 chars
   --  with CRLF line endings.

end SMTP.Base64;
