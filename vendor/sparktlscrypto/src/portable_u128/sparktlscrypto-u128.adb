package body SPARKTLSCrypto.U128 with
   SPARK_Mode => On
is

   function "+" (A, B : Uint128) return Uint128 is
      S_Lo  : constant Unsigned_64 := A.Lo + B.Lo;
      Carry : constant Unsigned_64 := Boolean'Pos (S_Lo < A.Lo);
   begin
      return (Hi => A.Hi + B.Hi + Carry, Lo => S_Lo);
   end "+";

   function Add_U64 (A : Uint128; B : Unsigned_64) return Uint128 is
      S_Lo  : constant Unsigned_64 := A.Lo + B;
      Carry : constant Unsigned_64 := Boolean'Pos (S_Lo < A.Lo);
   begin
      return (Hi => A.Hi + Carry, Lo => S_Lo);
   end Add_U64;

   function Mul_64 (A, B : Unsigned_64) return Uint128 is
      A_Lo : constant Unsigned_64 := A and 16#FFFF_FFFF#;
      A_Hi : constant Unsigned_64 := Shift_Right (A, 32);
      B_Lo : constant Unsigned_64 := B and 16#FFFF_FFFF#;
      B_Hi : constant Unsigned_64 := Shift_Right (B, 32);

      P00  : constant Unsigned_64 := A_Lo * B_Lo;
      P01  : constant Unsigned_64 := A_Lo * B_Hi;
      P10  : constant Unsigned_64 := A_Hi * B_Lo;
      P11  : constant Unsigned_64 := A_Hi * B_Hi;

      Mid1 : constant Unsigned_64 :=
        Shift_Right (P00, 32)
        + (P01 and 16#FFFF_FFFF#)
        + (P10 and 16#FFFF_FFFF#);

      Lo   : constant Unsigned_64 :=
        (P00 and 16#FFFF_FFFF#)
        or Shift_Left (Mid1 and 16#FFFF_FFFF#, 32);

      Hi   : constant Unsigned_64 :=
        P11
        + Shift_Right (P01, 32)
        + Shift_Right (P10, 32)
        + Shift_Right (Mid1, 32);
   begin
      return (Hi => Hi, Lo => Lo);
   end Mul_64;

   procedure Add_Carry
     (A, B, Cin : in  Unsigned_64;
      Sum, Cout : out Unsigned_64)
   is
      S1 : constant Unsigned_64 := A + B;
      C1 : constant Unsigned_64 := Boolean'Pos (S1 < A);
      S2 : constant Unsigned_64 := S1 + Cin;
      C2 : constant Unsigned_64 := Boolean'Pos (S2 < S1);
   begin
      Sum  := S2;
      Cout := C1 + C2;
   end Add_Carry;

   procedure Sub_Borrow
     (A, B, Bin  : in  Unsigned_64;
      Diff, Bout : out Unsigned_64)
   is
      D1 : constant Unsigned_64 := A - B;
      B1 : constant Unsigned_64 := Boolean'Pos (A < B);
      D2 : constant Unsigned_64 := D1 - Bin;
      B2 : constant Unsigned_64 := Boolean'Pos (D1 < Bin);
   begin
      Diff := D2;
      Bout := B1 + B2;
   end Sub_Borrow;

end SPARKTLSCrypto.U128;
