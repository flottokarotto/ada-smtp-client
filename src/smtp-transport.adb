pragma Ada_2022;

with Ada.Calendar;
with Ada.Calendar.Formatting;
with Ada.Directories;
with Ada.Exceptions;
with Ada.Streams;
with Ada.Unchecked_Deallocation;
with GNAT.Semaphores;
with SPARKNaCl;
with SPARKTLS.Client;
with SPARKTLS.Initialize;
with SPARKTLS.RBG;
with SPARKTLS.System_Roots;
with System;
with X509;

package body SMTP.Transport is

   use type SPARKNaCl.N32;
   use type SPARKTLS.Connection_State;
   use type GNAT.Sockets.Family_Type;
   use type GNAT.Sockets.Selector_Status;
   use type GNAT.Sockets.Socket_Type;
   use type Ada.Streams.Stream_Element_Offset;

   procedure Free_Session is new Ada.Unchecked_Deallocation
     (SPARKTLS.Client_Session, Client_Session_Access);

   procedure Free_Pool is new Ada.Unchecked_Deallocation
     (SPARKTLS.Handshake_Pool, Handshake_Pool_Access);

   procedure Free_Trust_Store is new Ada.Unchecked_Deallocation
     (SPARKTLS.Trust_Store, Trust_Store_Access);

   ---------------------------------------------------------------------------
   --  Library-level SPARKTLS initialization (file I/O runs outside any
   --  protected body; each connection owns its own Handshake_Pool for TLS)
   ---------------------------------------------------------------------------

   System_Roots_Cache : aliased SPARKTLS.Trust_Store;

   Init_Lock : GNAT.Semaphores.Binary_Semaphore
     (Initially_Available => True, Ceiling => System.Default_Priority);

   TLS_Init_Done   : Boolean := False;
   TLS_Init_OK     : Boolean := False;
   Roots_Init_Done : Boolean := False;
   Roots_Init_OK   : Boolean := False;

   procedure Ensure_TLS_Initialized (OK : out Boolean) is
      Result : Boolean;
   begin
      Init_Lock.Seize;
      begin
         if not TLS_Init_Done then
            SPARKTLS.Initialize (TLS_Init_OK, Mode => SPARKTLS.Non_FIPS);
            TLS_Init_Done := True;
         end if;
         Result := TLS_Init_OK;
      exception
         when others =>
            Init_Lock.Release;
            raise;
      end;
      Init_Lock.Release;
      OK := Result;
   end Ensure_TLS_Initialized;

   procedure Ensure_System_Roots (OK : out Boolean) is
      Loaded : Natural := 0;
      Result : Boolean;

      procedure Try_Bundle (Path : String) is
      begin
         if not Roots_Init_OK and then Ada.Directories.Exists (Path) then
            SPARKTLS.System_Roots.Load_Bundle
              (System_Roots_Cache, Path, Loaded, Roots_Init_OK);
         end if;
      end Try_Bundle;
   begin
      Init_Lock.Seize;
      begin
         if not Roots_Init_Done then
            Roots_Init_OK := False;
            Try_Bundle ("/etc/ssl/certs/ca-certificates.crt");
            Try_Bundle ("/etc/pki/tls/certs/ca-bundle.crt");
            Try_Bundle ("/etc/ssl/ca-bundle.pem");
            Roots_Init_Done := True;
         end if;
         Result := Roots_Init_OK;
      exception
         when others =>
            Init_Lock.Release;
            raise;
      end;
      Init_Lock.Release;
      OK := Result;
   end Ensure_System_Roots;

   ---------------------------------------------------------------------------
   --  UTC clock callback for X.509 certificate validity checking
   ---------------------------------------------------------------------------

   function Current_UTC_Time return X509.Date_Time is
      use Ada.Calendar;
      Now : constant Time := Clock;
      Y   : Year_Number;
      Mo  : Month_Number;
      D   : Day_Number;
      Hr  : Ada.Calendar.Formatting.Hour_Number;
      Mn  : Ada.Calendar.Formatting.Minute_Number;
      Sc  : Ada.Calendar.Formatting.Second_Number;
      SS  : Ada.Calendar.Formatting.Second_Duration;
   begin
      Ada.Calendar.Formatting.Split
        (Now, Y, Mo, D, Hr, Mn, Sc, SS, Time_Zone => 0);  --  adalang-analyzer: ignore Dead_Store -- rationale: stdlib Split requires out Sub_Second, unused in X509.Date_Time
      return
        (Year   => Y,
         Month  => Mo,
         Day    => D,
         Hour   => Hr,
         Minute => Mn,
         Second => Sc);
   end Current_UTC_Time;

   ---------------------------------------------------------------------------
   --  Low-level socket helpers
   ---------------------------------------------------------------------------

   function Map_Family (F : SMTP.Family_Type) return GNAT.Sockets.Family_Type is
   begin
      case F is
         when Family_Unspec => return GNAT.Sockets.Family_Unspec;
         when Family_Inet   => return GNAT.Sockets.Family_Inet;
         when Family_Inet6  => return GNAT.Sockets.Family_Inet6;
      end case;
   end Map_Family;

   procedure Send_Stream_All
     (Sock : GNAT.Sockets.Socket_Type;
      Data : Ada.Streams.Stream_Element_Array)
   is
      Offset : Ada.Streams.Stream_Element_Offset := Data'First;
      Last   : Ada.Streams.Stream_Element_Offset;
   begin
      while Offset <= Data'Last loop
         GNAT.Sockets.Send_Socket (Sock, Data (Offset .. Data'Last), Last);
         if Last < Offset then
            raise Server_Error with "Socket closed while writing data";
         end if;
         Offset := Last + 1;
      end loop;
   exception
      when E : GNAT.Sockets.Socket_Error =>
         raise Server_Error
           with "Socket send error: " & Ada.Exceptions.Exception_Message (E);
   end Send_Stream_All;

   procedure Send_TLS_Bytes
     (Sock : GNAT.Sockets.Socket_Type;
      Data : SPARKNaCl.Byte_Seq)
   is
      Buf : Ada.Streams.Stream_Element_Array
        (1 .. Ada.Streams.Stream_Element_Offset (Data'Length));
      J   : Ada.Streams.Stream_Element_Offset := 1;
   begin
      if Data'Length = 0 then
         return;
      end if;
      for I in Data'Range loop
         Buf (J) := Ada.Streams.Stream_Element (Data (I));
         J := J + 1;
      end loop;
      Send_Stream_All (Sock, Buf);
   end Send_TLS_Bytes;

   function Recv_Exact
     (Sock : GNAT.Sockets.Socket_Type;
      Buf  : out SPARKNaCl.Byte_Seq) return Boolean
   is
      Total  : constant Ada.Streams.Stream_Element_Offset :=
        Ada.Streams.Stream_Element_Offset (Buf'Length);
      Raw    : Ada.Streams.Stream_Element_Array (1 .. Total);
      Offset : Ada.Streams.Stream_Element_Offset := 1;
      Last   : Ada.Streams.Stream_Element_Offset;
   begin
      Buf := [others => 0];
      while Offset <= Total loop
         GNAT.Sockets.Receive_Socket (Sock, Raw (Offset .. Total), Last);
         if Last < Offset then
            if Offset = 1 then
               return False;
            else
               raise Server_Error with "Unexpected EOF in TLS record";
            end if;
         end if;
         Offset := Last + 1;
      end loop;

      for K in 0 .. Buf'Length - 1 loop
         Buf (Buf'First + SPARKNaCl.N32 (K)) :=
           SPARKNaCl.Byte (Raw (Ada.Streams.Stream_Element_Offset (K) + 1));
      end loop;
      return True;
   exception
      when E : GNAT.Sockets.Socket_Error =>
         raise Server_Error
           with "Socket receive error: " & Ada.Exceptions.Exception_Message (E);
   end Recv_Exact;

   procedure Drain_And_Send (Conn : in out Connection) is
      Out_Buf : SPARKNaCl.Byte_Seq (0 .. 16644);
      N       : SPARKNaCl.N32;
   begin
      loop
         SPARKTLS.Drain_Ciphertext (Conn.TLS_Sess.all, Out_Buf, N);
         exit when N = 0;
         Send_TLS_Bytes (Conn.Sock, Out_Buf (0 .. N - 1));
      end loop;
   end Drain_And_Send;

   procedure Feed_One_TLS_Record
     (Conn : in out Connection;
      EOF  : out Boolean)
   is
      Net_Buf : SPARKNaCl.Byte_Seq (0 .. 16644);
      Rec_Len : SPARKNaCl.N32;
      Fed     : SPARKNaCl.N32;
   begin
      EOF := False;
      if not Recv_Exact (Conn.Sock, Net_Buf (0 .. 4)) then
         EOF := True;
         return;
      end if;

      Rec_Len :=
        SPARKNaCl.N32 (Net_Buf (3)) * 256 + SPARKNaCl.N32 (Net_Buf (4));
      if Rec_Len = 0 or else Rec_Len > 16640 then
         raise Server_Error
           with "Invalid TLS record length:" & SPARKNaCl.N32'Image (Rec_Len);
      end if;

      if not Recv_Exact (Conn.Sock, Net_Buf (5 .. 4 + Rec_Len)) then
         raise Server_Error with "Truncated TLS record from server";
      end if;

      SPARKTLS.Feed_Ciphertext (Conn.TLS_Sess.all, Net_Buf (0 .. 4 + Rec_Len), Fed);
      if Fed /= 5 + Rec_Len then
         raise Server_Error with "SPARKTLS input buffer overflow";
      end if;
   end Feed_One_TLS_Record;

   procedure Compact_Plain_Buf (Conn : in out Connection) is
      Remaining : Natural;
   begin
      if Conn.Plain_Pos > Conn.Plain_Len then
         Conn.Plain_Pos := 1;
         Conn.Plain_Len := 0;
      elsif Conn.Plain_Pos > 1 then
         Remaining := Conn.Plain_Len - Conn.Plain_Pos + 1;
         Conn.Plain_Buf (1 .. Remaining) :=
           Conn.Plain_Buf (Conn.Plain_Pos .. Conn.Plain_Len);
         Conn.Plain_Pos := 1;
         Conn.Plain_Len := Remaining;
      end if;
   end Compact_Plain_Buf;

   procedure Append_Plain_Bytes
     (Conn : in out Connection;
      Data : SPARKNaCl.Byte_Seq)
   is
   begin
      Compact_Plain_Buf (Conn);
      if Conn.Plain_Len + Data'Length > Plain_Buf_Capacity then
         raise Server_Error with "SMTP reply line exceeds buffer capacity";
      end if;
      for I in Data'Range loop
         Conn.Plain_Len := Conn.Plain_Len + 1;
         Conn.Plain_Buf (Conn.Plain_Len) := Character'Val (Data (I));
      end loop;
   end Append_Plain_Bytes;

   procedure Fill_Plain_Buffer (Conn : in out Connection) is
      use Ada.Streams;
   begin
      Compact_Plain_Buf (Conn);
      if Conn.Plain_Len >= Plain_Buf_Capacity then
         raise Server_Error with "SMTP reply line exceeds buffer capacity";
      end if;

      if not Conn.TLS_Active then
         declare
            Avail : constant Stream_Element_Offset :=
              Stream_Element_Offset (Plain_Buf_Capacity - Conn.Plain_Len);
            Buf   : Stream_Element_Array (1 .. Avail);
            Last  : Stream_Element_Offset;
         begin
            GNAT.Sockets.Receive_Socket (Conn.Sock, Buf, Last);
            if Last < Buf'First then
               raise Server_Error with "SMTP server closed connection unexpectedly";
            end if;
            for I in Buf'First .. Last loop
               Conn.Plain_Len := Conn.Plain_Len + 1;
               Conn.Plain_Buf (Conn.Plain_Len) := Character'Val (Buf (I));
            end loop;
         exception
            when E : GNAT.Sockets.Socket_Error =>
               raise Server_Error
                 with "Socket receive error: " & Ada.Exceptions.Exception_Message (E);
         end;
      else
         declare
            Res     : SPARKTLS.Action;
            App_Buf : SPARKNaCl.Byte_Seq (0 .. 16383);
            App_N   : SPARKNaCl.N32;
            EOF     : Boolean;
         begin
            loop
               if SPARKTLS.Has_Plaintext (Conn.TLS_Sess.all) then
                  SPARKTLS.Read_Plaintext (Conn.TLS_Sess.all, App_Buf, App_N);
                  if App_N > 0 then
                     Append_Plain_Bytes (Conn, App_Buf (0 .. App_N - 1));
                     return;
                  end if;
               end if;

               SPARKTLS.Client.Advance (Conn.TLS_Sess.all, Conn.TLS_Pool.all, Res);

               case Res is
                  when SPARKTLS.Plaintext_Ready =>
                     SPARKTLS.Read_Plaintext (Conn.TLS_Sess.all, App_Buf, App_N);
                     if App_N > 0 then
                        Append_Plain_Bytes (Conn, App_Buf (0 .. App_N - 1));
                        return;
                     end if;

                  when SPARKTLS.Has_Output =>
                     Drain_And_Send (Conn);
                     if SPARKTLS.State (Conn.TLS_Sess.all) = SPARKTLS.Error_State then
                        raise Server_Error
                          with "TLS error: " &
                            SPARKTLS.Describe (SPARKTLS.Last_Error (Conn.TLS_Sess.all));
                     end if;

                  when SPARKTLS.Need_Input =>
                     Feed_One_TLS_Record (Conn, EOF);
                     if EOF then
                        if SPARKTLS.Peer_Closed_Cleanly (Conn.TLS_Sess.all) then
                           raise Server_Error with "SMTP server closed TLS connection";
                        else
                           raise Server_Error
                             with "SMTP server closed connection without TLS close_notify";
                        end if;
                     end if;

                  when SPARKTLS.Shutdown =>
                     raise Server_Error with "SMTP server closed TLS connection";

                  when SPARKTLS.Error_Alert =>
                     Drain_And_Send (Conn);
                     raise Server_Error
                       with "TLS error: " &
                         SPARKTLS.Describe (SPARKTLS.Last_Error (Conn.TLS_Sess.all));

                  when SPARKTLS.OK | SPARKTLS.Handshake_Done =>  --  adalang-analyzer: ignore Null_Case_Alternative -- rationale: exhaustive case on SPARKTLS.Action; no action needed
                     null;
               end case;
            end loop;
         end;
      end if;
   end Fill_Plain_Buffer;

   function Read_Line (Conn : in out Connection) return String is
      LF_Pos   : Natural;
      Line_End : Natural;
   begin
      loop
         LF_Pos := 0;
         for I in Conn.Plain_Pos .. Conn.Plain_Len loop
            if Conn.Plain_Buf (I) = ASCII.LF then
               LF_Pos := I;
               exit;
            end if;
         end loop;

         if LF_Pos > 0 then
            Line_End := LF_Pos - 1;
            if Line_End >= Conn.Plain_Pos and then Conn.Plain_Buf (Line_End) = ASCII.CR then
               Line_End := Line_End - 1;
            end if;

            declare
               Line : constant String := Conn.Plain_Buf (Conn.Plain_Pos .. Line_End);
            begin
               Conn.Plain_Pos := LF_Pos + 1;
               if Conn.Plain_Pos > Conn.Plain_Len then
                  Conn.Plain_Pos := 1;
                  Conn.Plain_Len := 0;
               end if;
               return Line;
            end;
         end if;

         Fill_Plain_Buffer (Conn);
      end loop;
   end Read_Line;

   ---------------------------------------------------------------------------
   --  Public Transport API
   ---------------------------------------------------------------------------

   -------------
   -- Connect --
   -------------

   procedure Connect
     (Conn   : in out Connection;
      Server : Receiver)
   is
      Host       : constant String := Server_Name (Server);
      Port_Num   : constant GNAT.Sockets.Port_Type :=
        GNAT.Sockets.Port_Type (Port (Server));
      Req_Family : constant GNAT.Sockets.Family_Type :=
        Map_Family (Family (Server));
      Sock       : GNAT.Sockets.Socket_Type := GNAT.Sockets.No_Socket;
      Timeout    : constant Duration := SMTP.Timeout (Server);

      procedure Try_Connect_Addr (Addr : GNAT.Sockets.Sock_Addr_Type) is
         S : GNAT.Sockets.Socket_Type;
      begin
         GNAT.Sockets.Create_Socket
           (Socket => S,
            Family => Addr.Family,
            Mode   => GNAT.Sockets.Socket_Stream);

         if Timeout > 0.0 and then Timeout < Forever then
            GNAT.Sockets.Set_Socket_Option
              (Socket => S,
               Level  => GNAT.Sockets.Socket_Level,
               Option => (Name => GNAT.Sockets.Receive_Timeout, Timeout => Timeout));
            GNAT.Sockets.Set_Socket_Option
              (Socket => S,
               Level  => GNAT.Sockets.Socket_Level,
               Option => (Name => GNAT.Sockets.Send_Timeout, Timeout => Timeout));
         end if;

         begin
            if Timeout > 0.0 and then Timeout < Forever then
               declare
                  Conn_Status : GNAT.Sockets.Selector_Status;
               begin
                  GNAT.Sockets.Connect_Socket
                    (Socket   => S,
                     Server   => Addr,
                     Timeout  => Timeout,
                     Selector => null,
                     Status   => Conn_Status);
                  if Conn_Status /= GNAT.Sockets.Completed then
                     raise GNAT.Sockets.Socket_Error
                       with (if Conn_Status = GNAT.Sockets.Expired
                             then "Connection timed out"
                             else "Connection aborted");
                  end if;
               end;
            else
               GNAT.Sockets.Connect_Socket (Socket => S, Server => Addr);
            end if;
         exception
            when others =>
               GNAT.Sockets.Close_Socket (S);
               raise;
         end;

         Sock := S;
      end Try_Connect_Addr;

      Is_Literal : Boolean := False;
      Lit_Addr   : GNAT.Sockets.Inet_Addr_Type;
   begin
      Close (Conn);

      begin
         Lit_Addr := GNAT.Sockets.Inet_Addr (Host);
         Is_Literal := True;
      exception
         when GNAT.Sockets.Socket_Error =>
            Is_Literal := False;
      end;

      if Is_Literal then
         if Req_Family /= GNAT.Sockets.Family_Unspec
           and then Lit_Addr.Family /= Req_Family
         then
            raise Server_Error
              with "Server address family mismatch for " & Host;
         end if;

         begin
            Try_Connect_Addr
              ((Family => Lit_Addr.Family,
                Addr   => Lit_Addr,
                Port   => Port_Num));
         exception
            when E : others =>
               raise Server_Error
                 with "Cannot connect to " & Host & ": " &
                   Ada.Exceptions.Exception_Message (E);
         end;
      else
         declare
            Count    : Natural;
            Matched  : Boolean := False;
            Last_Err : Unbounded_String;

            function Resolve return GNAT.Sockets.Host_Entry_Type is
            begin
               return GNAT.Sockets.Get_Host_By_Name (Host);
            exception
               when E : others =>
                  raise Server_Error
                    with "Cannot resolve SMTP host '" & Host & "': " &
                      Ada.Exceptions.Exception_Message (E);
            end Resolve;

            Host_Entry : constant GNAT.Sockets.Host_Entry_Type := Resolve;
         begin
            Count := GNAT.Sockets.Addresses_Length (Host_Entry);
            for Pass in 1 .. 2 loop
               for I in 1 .. Count loop
                  declare
                     IP : constant GNAT.Sockets.Inet_Addr_Type :=
                       GNAT.Sockets.Addresses (Host_Entry, I);
                     Use_Now : constant Boolean :=
                       (if Req_Family /= GNAT.Sockets.Family_Unspec then
                          Pass = 1 and then IP.Family = Req_Family
                        elsif Pass = 1 then
                          IP.Family = GNAT.Sockets.Family_Inet
                        else
                          IP.Family /= GNAT.Sockets.Family_Inet);
                  begin
                     if Use_Now then
                        Matched := True;
                        begin
                           Try_Connect_Addr
                             ((Family => IP.Family,
                               Addr   => IP,
                               Port   => Port_Num));
                           exit;
                        exception
                           when E : others =>
                              Last_Err := Ada.Strings.Unbounded.To_Unbounded_String
                                (Ada.Exceptions.Exception_Message (E));
                        end;
                     end if;
                  end;
               end loop;
               exit when Sock /= GNAT.Sockets.No_Socket;
            end loop;

            if Sock = GNAT.Sockets.No_Socket then
               if not Matched then
                  raise Server_Error
                    with "No matching IP address for host '" & Host & "'";
               else
                  raise Server_Error
                    with "Cannot connect to " & Host & ": " &
                      Ada.Strings.Unbounded.To_String (Last_Err);
               end if;
            end if;
         end;
      end if;

      Conn.Sock      := Sock;
      Conn.Connected := True;
      Conn.Plain_Pos := 1;
      Conn.Plain_Len := 0;

      if Security (Server) = TLS then
         Start_TLS (Conn, Server);
      end if;
   end Connect;

   ---------------
   -- Start_TLS --
   ---------------

   procedure Start_TLS
     (Conn   : in out Connection;
      Server : Receiver)
   is
      Host     : constant String := Server_Name (Server);
      CA_Path  : constant String := CA_File (Server);
      Verify   : constant Boolean := Verify_Certificate (Server);
      Init_OK  : Boolean;
      Roots_OK : Boolean;
      Trust    : SPARKTLS.Trust_Store_Access := null;
      Res      : SPARKTLS.Action;
   begin
      if not Conn.Connected then
         raise Server_Error with "Cannot start TLS on disconnected transport";
      end if;

      if Conn.TLS_Active then
         raise Server_Error with "TLS is already active";
      end if;

      --  Reject any buffered plaintext bytes received before the TLS handshake
      --  to prevent RFC 3207 STARTTLS response injection.
      if Conn.Plain_Pos <= Conn.Plain_Len then
         Close (Conn);
         raise Server_Error
           with "Unexpected plaintext data buffered before STARTTLS handshake";
      end if;
      Conn.Plain_Pos := 1;
      Conn.Plain_Len := 0;

      if Host'Length > SPARKTLS.Max_Hostname_Len then
         Close (Conn);
         raise Server_Error with "Server hostname exceeds SPARKTLS limit";
      end if;

      Ensure_TLS_Initialized (Init_OK);
      if not Init_OK then
         Close (Conn);
         raise Server_Error with "SPARKTLS initialization failed";
      end if;

      if Verify then
         if CA_Path'Length > 0 then
            declare
               Loaded : Natural := 0;
            begin
               Conn.Custom_Roots := new SPARKTLS.Trust_Store;
               SPARKTLS.System_Roots.Load_Bundle
                 (Conn.Custom_Roots.all, CA_Path, Loaded, Roots_OK);
               if not Roots_OK or else Loaded = 0 then
                  Close (Conn);
                  raise Server_Error
                    with "Failed to load CA certificate file: " & CA_Path;
               end if;
               Trust := Conn.Custom_Roots.all'Access;
            end;
         else
            Ensure_System_Roots (Roots_OK);
            if not Roots_OK then
               Close (Conn);
               raise Server_Error
                 with "Failed to load system root CA certificates";
            end if;
            Trust := System_Roots_Cache'Access;
         end if;
      end if;

      Conn.TLS_Pool := new SPARKTLS.Handshake_Pool (Size => 1);
      Conn.TLS_Sess := new SPARKTLS.Client_Session;

      declare
         Cfg : constant SPARKTLS.Config :=
           (Server_Name          => SPARKTLS.To_Name (Host),
            Skip_Verify          => not Verify,
            Skip_Hostname_Verify => not Verify,
            Verify_Mode          => SPARKTLS.Mode_WebPKI,
            Algorithms           => SPARKTLS.Non_FIPS,
            Get_Time             => Current_UTC_Time'Access,
            Trust                => Trust,
            others               => <>);
      begin
         Conn.TLS_Sess.all := SPARKTLS.Client.Configure (Cfg, Conn.TLS_Pool.all);
      end;

      Handshake : loop
         SPARKTLS.Client.Advance (Conn.TLS_Sess.all, Conn.TLS_Pool.all, Res);

         case Res is
            when SPARKTLS.Has_Output =>
               Drain_And_Send (Conn);
               if SPARKTLS.State (Conn.TLS_Sess.all) = SPARKTLS.Error_State then
                  declare
                     Msg : constant String :=
                       SPARKTLS.Describe (SPARKTLS.Last_Error (Conn.TLS_Sess.all));
                  begin
                     Close (Conn);
                     raise Server_Error with "TLS handshake failed: " & Msg;
                  end;
               end if;

            when SPARKTLS.Need_Input =>
               declare
                  EOF : Boolean;
               begin
                  Feed_One_TLS_Record (Conn, EOF);
                  if EOF then
                     Close (Conn);
                     raise Server_Error
                       with "Connection closed during TLS handshake";
                  end if;
               end;

            when SPARKTLS.Handshake_Done =>
               Conn.TLS_Active := True;
               exit Handshake;

            when SPARKTLS.Plaintext_Ready =>
               declare
                  App_Buf : SPARKNaCl.Byte_Seq (0 .. 16383);
                  App_N   : SPARKNaCl.N32;
               begin
                  SPARKTLS.Read_Plaintext (Conn.TLS_Sess.all, App_Buf, App_N);
                  if App_N > 0 then
                     Append_Plain_Bytes (Conn, App_Buf (0 .. App_N - 1));
                  end if;
               end;

            when SPARKTLS.Error_Alert =>
               declare
                  Msg : constant String :=
                    SPARKTLS.Describe (SPARKTLS.Last_Error (Conn.TLS_Sess.all));
               begin
                  Drain_And_Send (Conn);
                  Close (Conn);
                  raise Server_Error with "TLS handshake failed: " & Msg;
               end;

            when SPARKTLS.Shutdown =>
               Close (Conn);
               raise Server_Error
                 with "Server closed connection during TLS handshake";

            when SPARKTLS.OK =>  --  adalang-analyzer: ignore Null_Case_Alternative -- rationale: exhaustive case on SPARKTLS.Action; continue handshake loop
               null;
         end case;
      end loop Handshake;
   exception
      when Server_Error =>
         raise;
      when E : others =>
         Close (Conn);
         raise Server_Error
           with "TLS error: " & Ada.Exceptions.Exception_Message (E);
   end Start_TLS;

   ------------------
   -- Is_Connected --
   ------------------

   function Is_Connected (Conn : Connection) return Boolean is
     (Conn.Connected);

   -------------------
   -- Is_TLS_Active --
   -------------------

   function Is_TLS_Active (Conn : Connection) return Boolean is
     (Conn.TLS_Active);

   --------------
   -- Send_Raw --
   --------------

   procedure Send_Raw
     (Conn : in out Connection;
      Data : String)
   is
      Max_Chunk : constant := 16384;
      Pos       : Natural := Data'First;
   begin
      if not Conn.Connected then
         raise Server_Error with "Cannot send on disconnected SMTP transport";
      end if;

      if Data'Length = 0 then
         return;
      end if;

      if not Conn.TLS_Active then
         while Pos <= Data'Last loop
            declare
               Chunk_Len : constant Natural :=
                 Natural'Min (Max_Chunk, Data'Last - Pos + 1);
               Buf : Ada.Streams.Stream_Element_Array
                 (1 .. Ada.Streams.Stream_Element_Offset (Chunk_Len));
               J   : Ada.Streams.Stream_Element_Offset := 1;
            begin
               for I in Pos .. Pos + Chunk_Len - 1 loop
                  Buf (J) := Ada.Streams.Stream_Element (Character'Pos (Data (I)));
                  J := J + 1;
               end loop;
               Send_Stream_All (Conn.Sock, Buf);
               Pos := Pos + Chunk_Len;
            end;
         end loop;
      else
         while Pos <= Data'Last loop
            if SPARKTLS.State (Conn.TLS_Sess.all) /= SPARKTLS.Connected then
               raise Server_Error with "TLS session is not connected";
            end if;
            if SPARKTLS.Write_Limit_Reached (Conn.TLS_Sess.all) then
               raise Server_Error with "TLS record write limit reached";
            end if;

            declare
               Chunk_Len : constant Natural :=
                 Natural'Min (Max_Chunk, Data'Last - Pos + 1);
               Plain   : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (Chunk_Len) - 1);
               Written : SPARKNaCl.N32;
            begin
               for K in 0 .. Chunk_Len - 1 loop
                  Plain (SPARKNaCl.N32 (K)) :=
                    SPARKNaCl.Byte (Character'Pos (Data (Pos + K)));
               end loop;

               SPARKTLS.Write_Plaintext (Conn.TLS_Sess.all, Plain, Written);
               Drain_And_Send (Conn);
               if Written = 0 then
                  raise Server_Error with "TLS Write_Plaintext stalled";
               end if;
               Pos := Pos + Natural (Written);
            end;
         end loop;
      end if;
   end Send_Raw;

   ---------------
   -- Send_Line --
   ---------------

   procedure Send_Line
     (Conn : in out Connection;
      Line : String)
   is
   begin
      Send_Raw (Conn, Line & ASCII.CR & ASCII.LF);
   end Send_Line;

   ----------------
   -- Read_Reply --
   ----------------

   procedure Read_Reply
     (Conn      : in out Connection;
      Code      : out Reply_Code;
      Reason    : out Ada.Strings.Unbounded.Unbounded_String;
      Full_Text : out Ada.Strings.Unbounded.Unbounded_String)
   is
      Max_Reply_Lines : constant := 256;
      Max_Reply_Bytes : constant := 65_536;

      First_Code  : Natural := 0;
      Line_Count  : Natural := 0;
      Total_Bytes : Natural := 0;
   begin
      if not Conn.Connected then
         raise Server_Error with "Cannot read from disconnected SMTP transport";
      end if;

      Full_Text := Null_Unbounded_String;
      Reason    := Null_Unbounded_String;

      loop
         if Line_Count >= Max_Reply_Lines then
            raise Server_Error with "SMTP reply exceeds maximum line count";
         end if;
         Line_Count := Line_Count + 1;

         declare
            Line : constant String := Read_Line (Conn);
            Val  : Natural;
            Sep  : Character;
            Text : Unbounded_String;
         begin
            if Line'Length > Max_Reply_Bytes - Total_Bytes then
               raise Server_Error with "SMTP reply exceeds maximum byte size";
            end if;
            Total_Bytes := Total_Bytes + Line'Length;

            if Line'Length < 3
              or else Line (Line'First) not in '0' .. '9'
              or else Line (Line'First + 1) not in '0' .. '9'
              or else Line (Line'First + 2) not in '0' .. '9'
            then
               raise Server_Error with "Malformed SMTP reply line: " & Line;
            end if;

            Val := Natural'Value (Line (Line'First .. Line'First + 2));
            if Val < Natural (Reply_Code'First) or else Val > Natural (Reply_Code'Last) then
               raise Server_Error with "Out-of-range SMTP reply code: " & Line;
            end if;

            if First_Code = 0 then
               First_Code := Val;
            elsif Val /= First_Code then
               raise Server_Error with "Inconsistent SMTP multiline reply code: " & Line;
            end if;

            if Line'Length = 3 then
               Sep := ' ';
               Text := Null_Unbounded_String;
            else
               Sep := Line (Line'First + 3);
               if Sep /= ' ' and then Sep /= '-' then
                  raise Server_Error with "Malformed SMTP reply separator: " & Line;
               end if;
               Text := To_Unbounded_String (Line (Line'First + 4 .. Line'Last));
            end if;

            if Full_Text = Null_Unbounded_String then
               Full_Text := Text;
            else
               Append (Full_Text, ASCII.LF & To_String (Text));
            end if;

            if Sep = ' ' then
               Code   := Reply_Code (Val);
               Reason := Text;
               exit;
            end if;
         end;
      end loop;
   end Read_Reply;

   ----------------
   -- Read_Reply --
   ----------------

   procedure Read_Reply
     (Conn   : in out Connection;
      Code   : out Reply_Code;
      Reason : out Ada.Strings.Unbounded.Unbounded_String)
   is
      Ignored : Unbounded_String;
   begin
      Read_Reply (Conn, Code, Reason, Ignored);
   end Read_Reply;

   -----------
   -- Close --
   -----------

   procedure Close (Conn : in out Connection) is
   begin
      if Conn.TLS_Sess /= null then
         if Conn.TLS_Active and then Conn.Connected then
            begin
               if SPARKTLS.State (Conn.TLS_Sess.all) = SPARKTLS.Connected then
                  SPARKTLS.Client.Close_Notify (Conn.TLS_Sess.all);
                  Drain_And_Send (Conn);
               end if;
            exception
               when others => null;  --  adalang-analyzer: ignore Exception_Swallowed -- rationale: best-effort Close_Notify during cleanup must not abort resource release
            end;
         end if;
         if Conn.TLS_Pool /= null then
            begin
               SPARKTLS.Drop (Conn.TLS_Sess.all, Conn.TLS_Pool.all);
            exception
               when others => null;  --  adalang-analyzer: ignore Exception_Swallowed -- rationale: best-effort TLS session drop during cleanup must not abort resource release
            end;
         end if;
         Free_Session (Conn.TLS_Sess);
      end if;

      if Conn.TLS_Pool /= null then
         Free_Pool (Conn.TLS_Pool);
      end if;

      if Conn.Custom_Roots /= null then
         Free_Trust_Store (Conn.Custom_Roots);
      end if;

      if Conn.Sock /= GNAT.Sockets.No_Socket then
         begin
            GNAT.Sockets.Close_Socket (Conn.Sock);
         exception
            when others => null;  --  adalang-analyzer: ignore Exception_Swallowed -- rationale: best-effort socket close during cleanup must not raise
         end;
         Conn.Sock := GNAT.Sockets.No_Socket;
      end if;

      Conn.TLS_Active := False;
      Conn.Connected  := False;
      Conn.Plain_Pos  := 1;
      Conn.Plain_Len  := 0;
   end Close;

   --------------
   -- Finalize --
   --------------

   overriding procedure Finalize (Conn : in out Connection) is
   begin
      Close (Conn);
   end Finalize;

   ----------------
   -- Random_Hex --
   ----------------

   function Random_Hex (Byte_Count : Positive) return String is
      Hex_Digits : constant array (SPARKNaCl.Byte range 0 .. 15) of Character :=
        ['0', '1', '2', '3', '4', '5', '6', '7',
         '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'];
      Init_OK    : Boolean;
      RBG_OK     : Boolean;
      Buf        : SPARKNaCl.Byte_Seq (0 .. SPARKNaCl.N32 (Byte_Count) - 1);
      Result     : String (1 .. 2 * Byte_Count);
      Pos        : Natural := 1;
   begin
      Ensure_TLS_Initialized (Init_OK);
      if not Init_OK then
         raise Server_Error with "SPARKTLS RNG initialization failed";
      end if;

      SPARKTLS.RBG.Random (Buf, RBG_OK);
      if not RBG_OK then
         raise Server_Error with "CSPRNG failure generating random token";
      end if;

      for B of Buf loop
         Result (Pos)     := Hex_Digits (SPARKNaCl.Byte (Natural (B) / 16));
         Result (Pos + 1) := Hex_Digits (SPARKNaCl.Byte (Natural (B) mod 16));
         Pos := Pos + 2;
      end loop;
      return Result;
   end Random_Hex;

end SMTP.Transport;
