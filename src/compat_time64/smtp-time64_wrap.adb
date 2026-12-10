pragma Ada_2022;

package body SMTP.Time64_Wrap is

   function Real_Gettimeofday
     (TV : System.Address;
      TZ : System.Address) return Interfaces.C.int
   with Import, Convention => C, External_Name => "__gettimeofday64";

   function Real_Clock_Gettime
     (Clock_Id : Interfaces.C.int;
      TP       : System.Address) return Interfaces.C.int
   with Import, Convention => C, External_Name => "__clock_gettime64";

   function Real_Clock_Getres
     (Clock_Id : Interfaces.C.int;
      Res      : System.Address) return Interfaces.C.int
   with Import, Convention => C, External_Name => "__clock_getres64";

   function Real_Nanosleep
     (Req      : System.Address;
      Rem_Time : System.Address) return Interfaces.C.int
   with Import, Convention => C, External_Name => "__nanosleep64";

   function Real_Select
     (Nfds      : Interfaces.C.int;
      Readfds   : System.Address;
      Writefds  : System.Address;
      Exceptfds : System.Address;
      Timeout   : System.Address) return Interfaces.C.int
   with Import, Convention => C, External_Name => "__select64";

   function Real_Pthread_Cond_Timedwait
     (Cond    : System.Address;
      Mutex   : System.Address;
      Abstime : System.Address) return Interfaces.C.int
   with Import, Convention => C, External_Name => "__pthread_cond_timedwait64";

   function Wrap_Gettimeofday
     (TV : System.Address;
      TZ : System.Address) return Interfaces.C.int
   is
   begin
      return Real_Gettimeofday (TV, TZ);
   end Wrap_Gettimeofday;

   function Wrap_Clock_Gettime
     (Clock_Id : Interfaces.C.int;
      TP       : System.Address) return Interfaces.C.int
   is
   begin
      return Real_Clock_Gettime (Clock_Id, TP);
   end Wrap_Clock_Gettime;

   function Wrap_Clock_Getres
     (Clock_Id : Interfaces.C.int;
      Res      : System.Address) return Interfaces.C.int
   is
   begin
      return Real_Clock_Getres (Clock_Id, Res);
   end Wrap_Clock_Getres;

   function Wrap_Nanosleep
     (Req      : System.Address;
      Rem_Time : System.Address) return Interfaces.C.int
   is
   begin
      return Real_Nanosleep (Req, Rem_Time);
   end Wrap_Nanosleep;

   function Wrap_Select
     (Nfds      : Interfaces.C.int;
      Readfds   : System.Address;
      Writefds  : System.Address;
      Exceptfds : System.Address;
      Timeout   : System.Address) return Interfaces.C.int
   is
   begin
      return Real_Select (Nfds, Readfds, Writefds, Exceptfds, Timeout);
   end Wrap_Select;

   function Wrap_Pthread_Cond_Timedwait
     (Cond    : System.Address;
      Mutex   : System.Address;
      Abstime : System.Address) return Interfaces.C.int
   is
   begin
      return Real_Pthread_Cond_Timedwait (Cond, Mutex, Abstime);
   end Wrap_Pthread_Cond_Timedwait;

end SMTP.Time64_Wrap;
