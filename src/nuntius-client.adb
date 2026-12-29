with Ada.Calendar;            use Ada.Calendar;
with Ada.Calendar.Formatting;
with Ada.Directories;
with Ada.Streams;             use Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Strings.Unbounded;   use Ada.Strings.Unbounded;
with Ada.Text_IO;
with GNAT.Sockets;            use GNAT.Sockets;
with Sigillum;                use Sigillum;
with Sigillum.PEM;
with Sigillum.TLS;
with Sigillum.X509;
with Nuntius.HTTP;
with Nuntius.URLs;            use Nuntius.URLs;

package body Nuntius.Client is

   package SIO renames Ada.Streams.Stream_IO;
   use type Sigillum.TLS.Phase;
   use type Sigillum.TLS.Problem;
   use type Nuntius.HTTP.Stage;
   use type Nuntius.HTTP.Problem;

   --  Where systems keep their trusted roots, in the order tried.
   Bundles : constant array (1 .. 4) of access constant String :=
     [new String'("/etc/ssl/certs/ca-certificates.crt"),      --  Debian, Arch, Manjaro
      new String'("/etc/pki/tls/certs/ca-bundle.crt"),        --  Fedora
      new String'("/etc/ssl/cert.pem"),                       --  Alpine, the BSDs
      new String'("/etc/ssl/ca-bundle.pem")];                 --  openSUSE

   type Trust_Access is access Sigillum.TLS.Trust_Store;
   type Session_Access is access Sigillum.TLS.Session;

   --  The roots, read once, by whichever task asks first.
   protected Roots is
      procedure Get (Store : out Trust_Access);
   private
      Loaded : Trust_Access;
   end Roots;

   protected body Roots is
      procedure Get (Store : out Trust_Access) is
      begin
         if Loaded = null then
            Loaded := new Sigillum.TLS.Trust_Store;
            for B of Bundles loop
               if Ada.Directories.Exists (B.all) then
                  declare
                     F    : Ada.Text_IO.File_Type;
                     Text : Unbounded_String;
                     From : Positive := 1;
                     Data : Byte_Array (1 .. 16_384);
                     Size : Natural;
                     Found, Ok : Boolean;
                  begin
                     Ada.Text_IO.Open (F, Ada.Text_IO.In_File, B.all);
                     while not Ada.Text_IO.End_Of_File (F) loop
                        Append (Text, Ada.Text_IO.Get_Line (F) & ASCII.LF);
                     end loop;
                     Ada.Text_IO.Close (F);
                     loop
                        Sigillum.PEM.Next_Certificate (To_String (Text), From, Data, Size, Found);
                        exit when not Found;
                        Sigillum.TLS.Add_Root (Loaded.all, Data (1 .. Size), Ok);
                     end loop;
                  end;
                  exit when Loaded.Count > 0;
               end if;
            end loop;
         end if;
         Store := Loaded;
      end Get;
   end Roots;

   --  Fresh random bytes from the system.
   procedure Random (Output : out Byte_Array; Ok : out Boolean) is
      F : SIO.File_Type;
   begin
      Output := [others => 0];
      SIO.Open (F, SIO.In_File, "/dev/urandom");
      Byte_Array'Read (SIO.Stream (F), Output);
      SIO.Close (F);
      Ok := True;
   exception
      when others =>
         Ok := False;
   end Random;

   function Now return Sigillum.X509.Time is
      T : constant String := Ada.Calendar.Formatting.Image (Clock);   --  UTC: "YYYY-MM-DD HH:MM:SS"
   begin
      return Sigillum.X509.Time'Value
        (T (1 .. 4) & T (6 .. 7) & T (9 .. 10) & T (12 .. 13) & T (15 .. 16) & T (18 .. 19));
   end Now;

   procedure Say (Answer : in out Result; What : Outcome; Detail : String := "") is
   begin
      Answer.What := What;
      Answer.Detail := To_Unbounded_String (Detail);
   end Say;

   --  One request, no redirect followed: the body (of a 200) into Part.
   procedure Fetch_Once
     (U : URL; Sink : not null access procedure (Data : Byte_Array); Max_Bytes : Natural; Deadline : Time;
      Answer : out Result; Next : out Unbounded_String)
   is
      Trust   : Trust_Access;
      S       : Session_Access := new Sigillum.TLS.Session;
      Socket  : Socket_Type;
      Joined  : Boolean := False;
      Reader  : Nuntius.HTTP.Reader;
      Asked   : Boolean := False;
      Buffer  : Byte_Array (0 .. 32_767);
      Size    : Natural;

      function Left return Duration is (Duration'Max (0.0, Deadline - Clock));

      procedure Flush is
      begin
         while Sigillum.TLS.Pending (S.all) > 0 loop
            Sigillum.TLS.Take (S.all, Buffer, Size);
            declare
               Raw  : Stream_Element_Array (1 .. Stream_Element_Offset (Size));
               Sent : Stream_Element_Offset := 0;
               Last : Stream_Element_Offset;
            begin
               for I in Raw'Range loop
                  Raw (I) := Stream_Element (Buffer (Natural (I) - 1));
               end loop;
               while Sent < Raw'Last loop
                  Send_Socket (Socket, Raw (Sent + 1 .. Raw'Last), Last);
                  exit when Last <= Sent;
                  Sent := Last;
               end loop;
            end;
         end loop;
      end Flush;

      --  Plain bytes from the session, through the HTTP reader, to Sink.
      procedure Drain is
         Body_Part : Byte_Array (0 .. 32_767);
         Got, Used, From : Natural;
      begin
         while Sigillum.TLS.Readable (S.all) > 0 loop
            Sigillum.TLS.Read (S.all, Buffer, Size);
            From := 0;
            while From < Size and then Nuntius.HTTP.Stage_Of (Reader) in Nuntius.HTTP.Reading_Head
                                                                       | Nuntius.HTTP.Reading_Body
            loop
               Nuntius.HTTP.Feed (Reader, Buffer (From .. Size - 1), Used, Body_Part, Got);
               From := From + Used;
               if Got > 0 and then Nuntius.HTTP.Status (Reader) = 200 then
                  Sink (Body_Part (0 .. Got - 1));
               end if;
               exit when Used = 0 and then Got = 0;
            end loop;
         end loop;
      end Drain;

      Hello_Random, Session_Id, Secret : Byte_Array (0 .. 31);
      Random_Ok : Boolean := True;
      Ok        : Boolean;
   begin
      Answer := (What => Malformed, Status => 0, Detail => Null_Unbounded_String);
      Next := Null_Unbounded_String;
      Roots.Get (Trust);
      if Trust.Count = 0 then
         Say (Answer, Untrusted, "no trusted roots were found on this system");
         return;
      end if;

      --  The name, then each of its addresses until one answers.
      declare
         function Look_Up return Address_Info_Array is
         begin
            return Get_Address_Info (Host (U), Natural'Image (U.Port) (2 .. Natural'Image (U.Port)'Last),
                                     Family_Unspec, Socket_Stream);
         exception
            when Socket_Error | Host_Error =>
               return Found : Address_Info_Array (1 .. 0);
         end Look_Up;
         Found  : constant Address_Info_Array := Look_Up;
         Status : Selector_Status;
      begin
         if Found'Length = 0 then
            Say (Answer, No_Such_Host, Host (U));
            return;
         end if;
         for A of Found loop
            exit when Left = 0.0;
            begin
               Create_Socket (Socket, A.Addr.Family);
               Connect_Socket (Socket, A.Addr, Duration'Min (Left, 15.0), Status => Status);
               if Status = Completed then
                  Joined := True;
                  exit;
               end if;
               Close_Socket (Socket);
            exception
               when Socket_Error =>
                  Close_Socket (Socket);
            end;
         end loop;
      end;
      if not Joined then
         Say (Answer, (if Left = 0.0 then Timed_Out else Unreachable), Host (U));
         return;
      end if;

      Random (Hello_Random, Ok);
      Random_Ok := Random_Ok and then Ok;
      Random (Session_Id, Ok);
      Random_Ok := Random_Ok and then Ok;
      Random (Secret, Ok);
      Random_Ok := Random_Ok and then Ok;
      if not Random_Ok then
         Close_Socket (Socket);
         Say (Answer, Secure_Failed, "no random bytes from /dev/urandom");
         return;
      end if;
      Nuntius.HTTP.Start (Reader, Max_Bytes);
      Sigillum.TLS.Begin_Handshake (S.all, Host (U), Hello_Random, Session_Id, Secret, Now);
      Sigillum.Wipe (Secret);
      Flush;

      loop
         exit when Nuntius.HTTP.Stage_Of (Reader) in Nuntius.HTTP.Done | Nuntius.HTTP.Broken;
         exit when Sigillum.TLS.State (S.all) in Sigillum.TLS.Closed | Sigillum.TLS.Failed;
         if Left = 0.0 then
            Say (Answer, Timed_Out, Host (U));
            exit;
         end if;
         declare
            Raw  : Stream_Element_Array (1 .. 16_384);
            Last : Stream_Element_Offset;
            Ends : Boolean := False;
         begin
            Set_Socket_Option (Socket, Socket_Level, (Receive_Timeout, Duration'Min (Left, 5.0)));
            begin
               Receive_Socket (Socket, Raw, Last);
               Ends := Last < Raw'First;
            exception
               when Socket_Error =>
                  Last := 0;   --  the wait ran out: look at the time again
            end;
            if Ends then
               --  The connection ended. Without close_notify a body read
               --  until the close may have been cut by an attacker.
               if Sigillum.TLS.State (S.all) = Sigillum.TLS.Closed then
                  Nuntius.HTTP.Closed (Reader);
               end if;
               exit;
            end if;
            declare
               Data : Byte_Array (0 .. Natural (Last) - 1);
               From : Natural := 0;
               Used : Natural;
            begin
               for I in Data'Range loop
                  Data (I) := Byte (Raw (Stream_Element_Offset (I) + 1));
               end loop;
               while From < Data'Length loop
                  Sigillum.TLS.Receive (S.all, Trust.all, Data (From .. Data'Last), Used);
                  From := From + Used;
                  if Sigillum.TLS.State (S.all) = Sigillum.TLS.Open and then not Asked then
                     Asked := True;
                     declare
                        Port_Part : constant String :=
                          (if U.Port = 443 then ""
                           else ":" & Natural'Image (U.Port) (2 .. Natural'Image (U.Port)'Last));
                        CRLF      : constant String := ASCII.CR & ASCII.LF;
                        Request   : constant String :=
                          "GET " & Path (U) & " HTTP/1.1" & CRLF
                          & "Host: " & Host (U) & Port_Part & CRLF
                          & "User-Agent: " & User_Agent & CRLF
                          & "Accept: */*" & CRLF
                          & "Accept-Encoding: identity" & CRLF
                          & "Connection: close" & CRLF & CRLF;
                     begin
                        Sigillum.TLS.Send (S.all, [for I in 0 .. Request'Length - 1 =>
                                                      Character'Pos (Request (Request'First + I))], Ok);
                     end;
                  end if;
                  Drain;
                  if Sigillum.TLS.State (S.all) = Sigillum.TLS.Closed then
                     Nuntius.HTTP.Closed (Reader);
                  end if;
                  exit when Used = 0 and then Sigillum.TLS.Readable (S.all) = 0;
               end loop;
            end;
            Flush;
         end;
      end loop;
      if Sigillum.TLS.State (S.all) = Sigillum.TLS.Open then
         Sigillum.TLS.Close (S.all);
         begin
            Flush;
         exception
            when Socket_Error => null;
         end;
      end if;
      Close_Socket (Socket);

      Answer.Status := Nuntius.HTTP.Status (Reader);
      if Answer.What = Timed_Out then
         null;
      elsif Sigillum.TLS.State (S.all) in Sigillum.TLS.Idle | Sigillum.TLS.Handshaking then
         Say (Answer, Secure_Failed, "the connection ended during the handshake");
      elsif Sigillum.TLS.State (S.all) = Sigillum.TLS.Failed then
         case Sigillum.TLS.Failure (S.all) is
            when Sigillum.TLS.Untrusted =>
               Say (Answer, Untrusted, "its certificate does not lead to a trusted root");
            when Sigillum.TLS.Wrong_Host =>
               Say (Answer, Untrusted, "its certificate is for other names than " & Host (U));
            when Sigillum.TLS.Expired =>
               Say (Answer, Untrusted, "its certificate is out of date");
            when others =>
               Say (Answer, Secure_Failed,
                    Sigillum.TLS.Failure (S.all)'Image
                    & (if Sigillum.TLS.Failure (S.all) = Sigillum.TLS.Alert
                       then Sigillum.TLS.Alert_Code (S.all)'Image else ""));
         end case;
      elsif Nuntius.HTTP.Stage_Of (Reader) = Nuntius.HTTP.Done then
         if Answer.Status = 200 then
            Say (Answer, Fetched);
         else
            Say (Answer, Refused, "the server answered" & Answer.Status'Image);
            Next := To_Unbounded_String (Nuntius.HTTP.Location (Reader));
         end if;
      else
         case Nuntius.HTTP.Why (Reader) is
            when Nuntius.HTTP.Too_Large => Say (Answer, Too_Large);
            when Nuntius.HTTP.Malformed => Say (Answer, Malformed);
            when others => Say (Answer, Cut_Short);
         end case;
         --  A redirect's head is enough, whatever became of its body.
         if Answer.Status in 301 | 302 | 303 | 307 | 308 then
            Next := To_Unbounded_String (Nuntius.HTTP.Location (Reader));
            Say (Answer, Refused, "the server answered" & Answer.Status'Image);
         end if;
      end if;
      pragma Unreferenced (S);
   exception
      when Socket_Error =>
         Close_Socket (Socket);
         Say (Answer, Unreachable, Host (U));
   end Fetch_Once;

   --  URL fetched, following redirects, its body (of the 200 at the end)
   --  given to Sink piece by piece.
   procedure Fetch
     (URL : String; Sink : not null access procedure (Data : Byte_Array); Max_Bytes : Natural; Seconds : Duration;
      Answer : out Result)
   is
      Deadline : constant Time := Clock + Seconds;
      U        : URLs.URL;
      Ok       : Boolean;
      Next     : Unbounded_String;
   begin
      Answer := (What => Bad_Address, Status => 0, Detail => To_Unbounded_String (URL));
      URLs.Parse (URL, U, Ok);
      if not Ok then
         return;
      end if;
      for Hop in 0 .. 5 loop
         Fetch_Once (U, Sink, Max_Bytes, Deadline, Answer, Next);
         exit when Answer.What /= Refused or else Answer.Status not in 301 | 302 | 303 | 307 | 308
           or else Length (Next) = 0;
         if Hop = 5 then
            Say (Answer, Too_Many_Redirects, URL);
            exit;
         end if;
         declare
            Base : constant URLs.URL := U;
         begin
            URLs.Resolve (Base, To_String (Next), U, Ok);
            if not Ok then
               Say (Answer, Bad_Address, "redirected to " & To_String (Next));   --  http: is not followed
               exit;
            end if;
         end;
      end loop;
   end Fetch;

   procedure Get_To_File (URL, Path : String; Max_Bytes : Natural; Seconds : Duration; Answer : out Result) is
      Part : constant String := Path & ".part";
      File : SIO.File_Type;

      procedure Write (Data : Byte_Array) is
         Raw : Stream_Element_Array (1 .. Stream_Element_Offset (Data'Length));
      begin
         for I in Raw'Range loop
            Raw (I) := Stream_Element (Data (Data'First + Natural (I) - 1));
         end loop;
         SIO.Write (File, Raw);
      end Write;
   begin
      begin
         SIO.Create (File, SIO.Out_File, Part);
      exception
         when others =>
            Answer := (What => Not_Saved, Status => 0, Detail => To_Unbounded_String (Path));
            return;
      end;
      Fetch (URL, Write'Access, Max_Bytes, Seconds, Answer);
      SIO.Close (File);
      begin
         if Answer.What = Fetched then
            if Ada.Directories.Exists (Path) then
               Ada.Directories.Delete_File (Path);
            end if;
            Ada.Directories.Rename (Part, Path);
         else
            Ada.Directories.Delete_File (Part);
         end if;
      exception
         when others =>
            Say (Answer, Not_Saved, Path);
      end;
   end Get_To_File;

   procedure Get (URL : String; Max_Bytes : Natural; Seconds : Duration; Answer : out Result; Data : out Bytes) is
      Size : Natural := 0;

      procedure Keep (Piece : Byte_Array) is
      begin
         if Data = null or else Data'Length - Size < Piece'Length then
            declare
               Wider : constant Bytes :=
                 new Byte_Array
                   (0 .. Natural'Max (Size + Piece'Length, Natural'Min (Max_Bytes, 2 * Size + 65_536)) - 1);
            begin
               if Data /= null then
                  Wider (0 .. Size - 1) := Data (Data'First .. Data'First + Size - 1);
                  Free (Data);
               end if;
               Data := Wider;
            end;
         end if;
         Data (Data'First + Size .. Data'First + Size + Piece'Length - 1) := Piece;
         Size := Size + Piece'Length;
      end Keep;
   begin
      Data := null;
      Fetch (URL, Keep'Access, Max_Bytes, Seconds, Answer);
      if Answer.What /= Fetched then
         Free (Data);
      elsif Data = null then
         Data := new Byte_Array (0 .. -1);
      elsif Size < Data'Length then
         declare
            Exact : constant Bytes := new Byte_Array'(Data (Data'First .. Data'First + Size - 1));
         begin
            Free (Data);
            Data := Exact;
         end;
      end if;
   end Get;

end Nuntius.Client;
