pragma Ada_2022;

with Interfaces.C;
with System;

--  Pure-Ada compatibility wrapper for 32-bit time64 (armhf glibc >= 2.34)
--  where GNAT runtime's System.OS_Primitives / System.OS_Interface import
--  un-redirected 32-bit time symbols ("gettimeofday", "clock_gettime", etc.)
--  despite s-oscons defining 64-bit timeval/timespec fields.

package SMTP.Time64_Wrap is

   function Wrap_Gettimeofday
     (TV : System.Address;
      TZ : System.Address) return Interfaces.C.int
   with Export, Convention => C, External_Name => "__wrap_gettimeofday";

   function Wrap_Clock_Gettime
     (Clock_Id : Interfaces.C.int;
      TP       : System.Address) return Interfaces.C.int
   with Export, Convention => C, External_Name => "__wrap_clock_gettime";

   function Wrap_Clock_Getres
     (Clock_Id : Interfaces.C.int;
      Res      : System.Address) return Interfaces.C.int
   with Export, Convention => C, External_Name => "__wrap_clock_getres";

   function Wrap_Nanosleep
     (Req      : System.Address;
      Rem_Time : System.Address) return Interfaces.C.int
   with Export, Convention => C, External_Name => "__wrap_nanosleep";

   function Wrap_Select
     (Nfds      : Interfaces.C.int;
      Readfds   : System.Address;
      Writefds  : System.Address;
      Exceptfds : System.Address;
      Timeout   : System.Address) return Interfaces.C.int
   with Export, Convention => C, External_Name => "__wrap_select";

   function Wrap_Pthread_Cond_Timedwait
     (Cond    : System.Address;
      Mutex   : System.Address;
      Abstime : System.Address) return Interfaces.C.int
   with Export, Convention => C, External_Name => "__wrap_pthread_cond_timedwait";

end SMTP.Time64_Wrap;
