with Interfaces; use Interfaces;

--  Pure-Ada constant-time 128-bit unsigned arithmetic for 32-bit targets
--  where GNAT's Interfaces.Unsigned_128 is only 64 bits wide.

package SPARKTLSCrypto.U128 with
   Pure,
   SPARK_Mode => On
is
   type Uint128 is record
      Hi : Unsigned_64;
      Lo : Unsigned_64;
   end record;

   Zero : constant Uint128 := (Hi => 0, Lo => 0);

   function From_U64 (X : Unsigned_64) return Uint128 is
     ((Hi => 0, Lo => X))
   with Inline;

   function "+" (A, B : Uint128) return Uint128
   with Inline;

   function Add_U64 (A : Uint128; B : Unsigned_64) return Uint128
   with Inline;

   function Mul_64 (A, B : Unsigned_64) return Uint128
   with Inline;

   function Mul_Add (A, B, C : Unsigned_64) return Uint128 is
     (Add_U64 (Mul_64 (A, B), C))
   with Inline;

   function Mul_Add_Add (A, B, C, D : Unsigned_64) return Uint128 is
     (Add_U64 (Add_U64 (Mul_64 (A, B), C), D))
   with Inline;

   function Shift_Right_51 (X : Uint128) return Unsigned_64 is
     (Shift_Right (X.Lo, 51) or Shift_Left (X.Hi, 13))
   with Inline;

   procedure Add_Carry
     (A, B, Cin : in  Unsigned_64;
      Sum, Cout : out Unsigned_64)
   with Inline;

   procedure Sub_Borrow
     (A, B, Bin  : in  Unsigned_64;
      Diff, Bout : out Unsigned_64)
   with Inline;

end SPARKTLSCrypto.U128;
