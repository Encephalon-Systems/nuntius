--  Nuntius's readers, offline: addresses, and HTTP answers fed whole, a
--  byte at a time, and in every two-piece split.
with Ada.Command_Line;
with Ada.Text_IO;     use Ada.Text_IO;
with Sigillum;        use Sigillum;
with Nuntius.HTTP;    use Nuntius.HTTP;
with Nuntius.URLs;    use Nuntius.URLs;

procedure Test_Nuntius is
   Passed, Failed : Natural := 0;

   procedure Check (Name : String; Ok : Boolean) is
   begin
      if Ok then
         Passed := Passed + 1;
      else
         Failed := Failed + 1;
         Put_Line ("FAILED: " & Name);
      end if;
   end Check;

   procedure Address (Text : String; Want_Ok : Boolean; Want_Host : String := ""; Want_Port : Natural := 443;
                      Want_Path : String := "") is
      U  : URL;
      Ok : Boolean;
   begin
      Parse (Text, U, Ok);
      Check ("address " & Text, Ok = Want_Ok
             and then (not Ok or else (Host (U) = Want_Host and then U.Port = Want_Port
                                       and then Path (U) = Want_Path)));
   end Address;

   procedure Leads (Base_Text, Location : String; Want_Ok : Boolean; Want_Host, Want_Path : String := "") is
      B, U : URL;
      Ok   : Boolean;
   begin
      Parse (Base_Text, B, Ok);
      Resolve (B, Location, U, Ok);
      Check ("resolve " & Location, Ok = Want_Ok
             and then (not Ok or else (Host (U) = Want_Host and then Path (U) = Want_Path)));
   end Leads;

   function Bytes (S : String) return Byte_Array is
     ([for I in 0 .. S'Length - 1 => Character'Pos (S (S'First + I))]);

   CRLF : constant String := ASCII.CR & ASCII.LF;

   --  Feeds Data in pieces cut at the places listed (byte counts), then
   --  the close if Close; returns the stage, status, why and body.
   type Outcome is record
      Phase  : Stage;
      Fault  : Nuntius.HTTP.Problem;
      Code   : Natural;
      Text   : String (1 .. 4_096);
      Length : Natural;
      Where  : String (1 .. 200);
      Where_Length : Natural;
   end record;

   function Run (Data : String; Cut : Natural; Close : Boolean; Max_Body : Natural := 1_000;
                 Room : Positive := 100) return Outcome is
      R    : Reader;
      All_Data : constant Byte_Array := Bytes (Data);
      Out_Buf : Byte_Array (0 .. Room - 1);
      Res  : Outcome := (Phase => Broken, Fault => None, Code => 0, Text => [others => ' '], Length => 0,
                         Where => [others => ' '], Where_Length => 0);
      procedure Take (Piece : Byte_Array) is
         From : Natural := Piece'First;
         Used, Got : Natural;
      begin
         while From <= Piece'Last loop
            Feed (R, Piece (From .. Piece'Last), Used, Out_Buf, Got);
            for I in 0 .. Got - 1 loop
               Res.Length := Res.Length + 1;
               Res.Text (Res.Length) := Character'Val (Out_Buf (I));
            end loop;
            From := From + Used;
            exit when Used = 0 and then Got = 0;
         end loop;
      end Take;
   begin
      Start (R, Max_Body);
      if Cut = 0 then
         for I in All_Data'Range loop
            Take (All_Data (I .. I));
         end loop;
      else
         Take (All_Data (All_Data'First .. All_Data'First + Cut - 1));
         Take (All_Data (All_Data'First + Cut .. All_Data'Last));
      end if;
      if Close then
         Closed (R);
      end if;
      Res.Phase := Stage_Of (R);
      Res.Fault := Why (R);
      Res.Code := Status (R);
      Res.Where_Length := Location (R)'Length;
      Res.Where (1 .. Res.Where_Length) := Location (R);
      return Res;
   end Run;

   --  Every way of cutting Data in two, and byte by byte, must agree.
   procedure Answer (Name, Data : String; Close : Boolean; Want : Stage; Want_Code : Natural := 0;
                     Want_Body : String := ""; Want_Fault : Nuntius.HTTP.Problem := None;
                     Max_Body : Natural := 1_000; Want_Where : String := "") is
      All_Agree : Boolean := True;
   begin
      for Cut in 0 .. Data'Length - 1 loop
         for Room in Positive range 1 .. 3 loop
            declare
               O : constant Outcome := Run (Data, Cut, Close, Max_Body, (if Room = 3 then 100 else Room));
            begin
               if O.Phase /= Want or else (Want = Broken and then O.Fault /= Want_Fault)
                 or else (Want_Code /= 0 and then O.Code /= Want_Code)
                 or else (Want = Done and then O.Text (1 .. O.Length) /= Want_Body)
                 or else O.Where (1 .. O.Where_Length) /= Want_Where
               then
                  if All_Agree then
                     Put_Line ("  " & Name & ": cut" & Cut'Image & " room" & Room'Image & " gave " & O.Phase'Image
                               & " " & O.Fault'Image & O.Code'Image & " [" & O.Text (1 .. O.Length) & "]");
                  end if;
                  All_Agree := False;
               end if;
            end;
         end loop;
      end loop;
      Check ("answer " & Name, All_Agree);
   end Answer;

   Long_Host : constant String (1 .. 254) := [others => 'a'];
begin
   --  Addresses
   Address ("https://example.org", True, "example.org", 443, "/");
   Address ("https://Example.ORG/Path?q=1", True, "example.org", 443, "/Path?q=1");
   Address ("HTTPS://example.org:8443/a/b", True, "example.org", 8443, "/a/b");
   Address ("https://example.org/a b", True, "example.org", 443, "/a%20b");
   Address ("https://example.org/caf" & Character'Val (16#C3#) & Character'Val (16#A9#), True, "example.org", 443,
            "/caf%C3%A9");
   Address ("https://example.org/page#part", True, "example.org", 443, "/page");
   Address ("https://example.org?x", True, "example.org", 443, "/?x");
   Address ("https://example.org./", True, "example.org", 443, "/");
   Address ("https://xn--bcher-kva.example/", True, "xn--bcher-kva.example", 443, "/");
   Address ("http://example.org/", False);
   Address ("ftp://example.org/", False);
   Address ("https://", False);
   Address ("https:///path", False);
   Address ("https://user:pass@example.org/", False);
   Address ("https://[::1]/", False);
   Address ("https://example.org:0/", False);
   Address ("https://example.org:65536/", False);
   Address ("https://example.org:/", False);
   Address ("https://example.org:44x/", False);
   Address ("https://exa_mple.org/", False);
   Address ("https://-example.org/", False);
   Address ("https://.example.org/", False);
   Address ("https://" & Long_Host & "/", False);
   Address ("example.org", False);
   Address ("https://10.255.255.1/", False);
   Address ("https://127.1/", False);
   Address ("https://2130706433/", False);
   Address ("https://1password.com/", True, "1password.com", 443, "/");
   Address ("https://a.b.c.d.example.123x/", True, "a.b.c.d.example.123x", 443, "/");
   Leads ("https://a.example/x/y", "/z", True, "a.example", "/z");
   Leads ("https://a.example/x/y", "//b.example/w", True, "b.example", "/w");
   Leads ("https://a.example/x/y", "https://c.example/", True, "c.example", "/");
   Leads ("https://a.example/x/y", "http://c.example/", False);
   Leads ("https://a.example/x/y", "javascript:alert(1)", False);

   --  Answers
   Answer ("by length", "HTTP/1.1 200 OK" & CRLF & "Content-Length: 5" & CRLF & CRLF & "hello", False, Done, 200,
           "hello");
   Answer ("bytes after the length are not body",
           "HTTP/1.1 200 OK" & CRLF & "Content-Length: 2" & CRLF & CRLF & "hello", False, Done, 200, "he");
   Answer ("no reason phrase", "HTTP/1.1 200" & CRLF & "content-length: 0" & CRLF & CRLF, False, Done, 200, "");
   Answer ("chunked", "HTTP/1.1 200 OK" & CRLF & "Transfer-Encoding: chunked" & CRLF & CRLF
           & "5;name=x" & CRLF & "hello" & CRLF & "A" & CRLF & ", world!!!" & CRLF & "0" & CRLF
           & "X-Trailer: 1" & CRLF & CRLF, False, Done, 200, "hello, world!!!");
   Answer ("until the close", "HTTP/1.0 200 OK" & CRLF & CRLF & "all of it", True, Done, 200, "all of it");
   Answer ("an interim answer first", "HTTP/1.1 100 Continue" & CRLF & CRLF & "HTTP/1.1 200 OK" & CRLF
           & "Content-Length: 2" & CRLF & CRLF & "ok", False, Done, 200, "ok");
   Answer ("no content", "HTTP/1.1 204 No Content" & CRLF & CRLF, False, Done, 204, "");
   Answer ("a redirect", "HTTP/1.1 301 Moved" & CRLF & "Location:  https://b.example/  " & CRLF
           & "Content-Length: 0" & CRLF & CRLF, False, Done, 301, "", Want_Where => "https://b.example/");
   Answer ("cut short by length", "HTTP/1.1 200 OK" & CRLF & "Content-Length: 9" & CRLF & CRLF & "hell", True,
           Broken, Want_Fault => Cut_Short);
   Answer ("cut short in the head", "HTTP/1.1 200 OK" & CRLF & "Content-Le", True, Broken, Want_Fault => Cut_Short);
   Answer ("cut short in a chunk", "HTTP/1.1 200 OK" & CRLF & "Transfer-Encoding: chunked" & CRLF & CRLF
           & "5" & CRLF & "hel", True, Broken, Want_Fault => Cut_Short);
   Answer ("too large by length", "HTTP/1.1 200 OK" & CRLF & "Content-Length: 11" & CRLF & CRLF, False, Broken,
           Want_Fault => Too_Large, Max_Body => 10);
   Answer ("too large until close", "HTTP/1.1 200 OK" & CRLF & CRLF & "12345678901", True, Broken,
           Want_Fault => Too_Large, Max_Body => 10);
   Answer ("too large in chunks", "HTTP/1.1 200 OK" & CRLF & "Transfer-Encoding: chunked" & CRLF & CRLF
           & "6" & CRLF & "123456" & CRLF & "6" & CRLF & "123456" & CRLF & "0" & CRLF & CRLF, False, Broken,
           Want_Fault => Too_Large, Max_Body => 10);
   Answer ("a huge chunk size", "HTTP/1.1 200 OK" & CRLF & "Transfer-Encoding: chunked" & CRLF & CRLF
           & "FFFFFFFFFFFFFFFFFFFF" & CRLF, False, Broken, Want_Fault => Too_Large);
   Answer ("two lengths", "HTTP/1.1 200 OK" & CRLF & "Content-Length: 5" & CRLF & "Content-Length: 6" & CRLF & CRLF,
           False, Broken, Want_Fault => Malformed);
   Answer ("the same length twice", "HTTP/1.1 200 OK" & CRLF & "Content-Length: 2" & CRLF & "Content-Length: 2"
           & CRLF & CRLF & "ok", False, Done, 200, "ok");
   Answer ("a length and chunking", "HTTP/1.1 200 OK" & CRLF & "Content-Length: 5" & CRLF
           & "Transfer-Encoding: chunked" & CRLF & CRLF, False, Broken, Want_Fault => Malformed);
   Answer ("gzip", "HTTP/1.1 200 OK" & CRLF & "Transfer-Encoding: gzip, chunked" & CRLF & CRLF, False, Broken,
           Want_Fault => Malformed);
   Answer ("a signed length", "HTTP/1.1 200 OK" & CRLF & "Content-Length: +5" & CRLF & CRLF, False, Broken,
           Want_Fault => Malformed);
   Answer ("a folded header", "HTTP/1.1 200 OK" & CRLF & "X-A: 1" & CRLF & " 2" & CRLF & CRLF, False, Broken,
           Want_Fault => Malformed);
   Answer ("a space before the colon", "HTTP/1.1 200 OK" & CRLF & "Content-Length : 5" & CRLF & CRLF, False, Broken,
           Want_Fault => Malformed);
   Answer ("not HTTP", "SSH-2.0-OpenSSH" & CRLF & CRLF, False, Broken, Want_Fault => Malformed);
   Answer ("HTTP/2 text", "HTTP/2 200 OK" & CRLF & CRLF, False, Broken, Want_Fault => Malformed);
   Answer ("a bad chunk end", "HTTP/1.1 200 OK" & CRLF & "Transfer-Encoding: chunked" & CRLF & CRLF
           & "2" & CRLF & "okX" & CRLF, False, Broken, Want_Fault => Malformed);
   Answer ("a bad chunk size", "HTTP/1.1 200 OK" & CRLF & "Transfer-Encoding: chunked" & CRLF & CRLF
           & "2g" & CRLF, False, Broken, Want_Fault => Malformed);
   declare
      Huge : constant String (1 .. 70_000) := [others => 'x'];
   begin
      Check ("a head too large", Run ("HTTP/1.1 200 OK" & CRLF & "X: " & Huge & CRLF & CRLF, 0, False).Fault
             = Too_Large);
   end;

   Put_Line ("nuntius:" & Passed'Image & " passed," & Failed'Image & " failed");
   if Failed > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_Nuntius;
