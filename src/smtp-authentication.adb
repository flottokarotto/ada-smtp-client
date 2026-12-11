pragma Ada_2022;

with Interfaces;

package body SMTP.Authentication is

   procedure Wipe (S : in out String) is
      type Volatile_Bytes is array (S'Range) of Interfaces.Unsigned_8
        with Volatile_Components;
      Bytes : Volatile_Bytes
        with Import, Address => S'Address;
   begin
      if S'Length > 0 then
         for I in Bytes'Range loop
            Bytes (I) := 0;
         end loop;
      end if;
   end Wipe;

end SMTP.Authentication;
