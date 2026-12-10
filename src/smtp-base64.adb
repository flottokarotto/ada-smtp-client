pragma Ada_2022;

with Interfaces; use Interfaces;

package body SMTP.Base64 is

   Alphabet : constant String (1 .. 64) :=
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

   function Encode_Core
     (Data      : Ada.Streams.Stream_Element_Array;
      Wrap_MIME : Boolean) return String
   is
      use Ada.Streams;

      Len : constant Natural := Data'Length;
   begin
      if Len = 0 then
         return "";
      end if;

      declare
         Groups    : constant Natural := (Len + 2) / 3;
         Raw_Chars : constant Natural := Groups * 4;
         Line_Breaks : constant Natural :=
           (if Wrap_MIME and then Raw_Chars > 76 then (Raw_Chars - 1) / 76 else 0);
         Result    : String (1 .. Raw_Chars + Line_Breaks * 2);
         Out_Idx   : Natural := 1;
         Col       : Natural := 0;
         In_Idx    : Stream_Element_Offset := Data'First;

         procedure Put_Char (C : Character) is
         begin
            if Wrap_MIME and then Col = 76 then
               Result (Out_Idx) := ASCII.CR;
               Result (Out_Idx + 1) := ASCII.LF;
               Out_Idx := Out_Idx + 2;
               Col := 0;
            end if;
            Result (Out_Idx) := C;
            Out_Idx := Out_Idx + 1;
            Col := Col + 1;
         end Put_Char;

         Rem_Bytes : Natural;
         B0, B1, B2 : Unsigned_32;
         Triple     : Unsigned_32;
      begin
         while In_Idx <= Data'Last loop
            Rem_Bytes := Natural (Data'Last - In_Idx + 1);
            B0 := Unsigned_32 (Data (In_Idx));
            B1 := (if Rem_Bytes >= 2 then Unsigned_32 (Data (In_Idx + 1)) else 0);
            B2 := (if Rem_Bytes >= 3 then Unsigned_32 (Data (In_Idx + 2)) else 0);

            Triple := Shift_Left (B0, 16) or Shift_Left (B1, 8) or B2;

            Put_Char (Alphabet (Natural (Shift_Right (Triple, 18) and 16#3F#) + 1));
            Put_Char (Alphabet (Natural (Shift_Right (Triple, 12) and 16#3F#) + 1));

            if Rem_Bytes >= 2 then
               Put_Char (Alphabet (Natural (Shift_Right (Triple, 6) and 16#3F#) + 1));
            else
               Put_Char ('=');
            end if;

            if Rem_Bytes >= 3 then
               Put_Char (Alphabet (Natural (Triple and 16#3F#) + 1));
            else
               Put_Char ('=');
            end if;

            if Rem_Bytes >= 3 then
               In_Idx := In_Idx + 3;
            else
               exit;
            end if;
         end loop;

         return Result (1 .. Out_Idx - 1);
      end;
   end Encode_Core;

   ------------
   -- Encode --
   ------------

   function Encode (Data : Ada.Streams.Stream_Element_Array) return String is
   begin
      return Encode_Core (Data, Wrap_MIME => False);
   end Encode;

   ------------
   -- Encode --
   ------------

   function Encode (Data : String) return String is
      use Ada.Streams;
      Buf : Stream_Element_Array (1 .. Stream_Element_Offset (Data'Length));
      J   : Stream_Element_Offset := 1;
   begin
      for I in Data'Range loop
         Buf (J) := Stream_Element (Character'Pos (Data (I)));
         J := J + 1;
      end loop;
      return Encode_Core (Buf, Wrap_MIME => False);
   end Encode;

   -----------------
   -- Encode_MIME --
   -----------------

   function Encode_MIME (Data : Ada.Streams.Stream_Element_Array) return String is
   begin
      return Encode_Core (Data, Wrap_MIME => True);
   end Encode_MIME;

end SMTP.Base64;
