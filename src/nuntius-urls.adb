package body Nuntius.URLs with SPARK_Mode is

   function Lower (C : Character) return Character is
     (if C in 'A' .. 'Z' then Character'Val (Character'Pos (C) + 32) else C);

   Hex_Digit : constant String := "0123456789ABCDEF";

   --  The path (with its query) into U, from Text, which starts with '/'
   --  or is empty; the fragment is dropped.
   procedure Set_Path (U : in out URL; Text : String; Ok : out Boolean) is
      N : Natural range 0 .. Max_Path := 0;

      procedure Put (C : Character) is
      begin
         if N < Max_Path then
            N := N + 1;
            U.Path (N) := C;
         else
            Ok := False;
         end if;
      end Put;
   begin
      Ok := True;
      U.Path := [others => ' '];
      if Text'Length = 0 or else Text (Text'First) /= '/' then
         Put ('/');
      end if;
      for C of Text loop
         exit when C = '#';
         if C <= ' ' or else C >= Character'Val (127) then
            Put ('%');
            Put (Hex_Digit (Character'Pos (C) / 16 + 1));
            Put (Hex_Digit (Character'Pos (C) mod 16 + 1));
         else
            Put (C);
         end if;
      end loop;
      U.Path_Length := N;
   end Set_Path;

   --  "host" or "host:port", into U. Refused: a user name, an IP address
   --  (certificates are checked by name), and any host or port that is not
   --  plainly one.
   procedure Set_Authority (U : in out URL; Text : String; Ok : out Boolean) is
      Colon : Natural := 0;

      --  The host, Text (Text'First .. Last), lowered, without a final dot.
      procedure Read_Host (Last : Integer; Ok : out Boolean) is
      begin
         Ok := False;
         if Last < Text'First or else Last - Text'First + 1 > Max_Host then
            return;
         end if;
         U.Host := [others => ' '];
         U.Host_Length := 0;
         for I in Text'First .. Last loop
            declare
               C : constant Character := Lower (Text (I));
            begin
               if C not in 'a' .. 'z' | '0' .. '9' | '-' | '.' then
                  return;
               end if;
               pragma Loop_Invariant (U.Host_Length = I - Text'First);   --  for the prover
               U.Host_Length := U.Host_Length + 1;
               U.Host (U.Host_Length) := C;
            end;
         end loop;
         if U.Host (1) = '.' or else U.Host (1) = '-' then
            return;
         end if;
         if U.Host (U.Host_Length) = '.' then
            U.Host_Length := U.Host_Length - 1;   --  "example.org." is example.org
         end if;
         Ok := U.Host_Length > 0;
      end Read_Host;

      --  Whether the host's last label is a number: an IPv4 address, or a
      --  name that looks like one.
      function Looks_Like_Address return Boolean is
         Last_Label : Positive := 1;
      begin
         for I in 1 .. U.Host_Length loop
            if U.Host (I) = '.' and then I < U.Host_Length then
               Last_Label := I + 1;
            end if;
         end loop;
         return (for all I in Last_Label .. U.Host_Length => U.Host (I) in '0' .. '9');
      end Looks_Like_Address;

      --  The port after the colon: 1 to 65_535, digits only.
      procedure Read_Port (Ok : out Boolean) is
         P : Natural := 0;
      begin
         Ok := False;
         if Colon = Text'Last or else Text'Last - Colon > 5 then
            return;
         end if;
         for I in Colon + 1 .. Text'Last loop
            --  Past 6_553, one more digit makes more than any port.
            if Text (I) not in '0' .. '9' or else P > 6_553 then
               return;
            end if;
            P := P * 10 + (Character'Pos (Text (I)) - Character'Pos ('0'));
         end loop;
         if P in 1 .. 65_535 then
            U.Port := P;
            Ok := True;
         end if;
      end Read_Port;

   begin
      Ok := False;
      for I in Text'Range loop
         pragma Loop_Invariant (Colon = 0 or else Colon in Text'First .. I - 1);   --  for the prover
         if Text (I) = ':' then
            Colon := I;
         elsif Text (I) in '@' | '[' | ']' then
            return;   --  a user name, or an IP literal: not read
         end if;
      end loop;
      Read_Host ((if Colon = 0 then Text'Last else Colon - 1), Ok);
      if not Ok or else Looks_Like_Address then
         Ok := False;
         return;
      end if;
      U.Port := 443;
      if Colon /= 0 then
         Read_Port (Ok);
      end if;
   end Set_Authority;

   procedure Parse (Text : String; Into : out URL; Ok : out Boolean) is
      Scheme : constant String := "https://";
   begin
      Into := (others => <>);
      Ok := False;
      if Text'Length <= Scheme'Length
        or else (for some I in 0 .. Scheme'Length - 1 => Lower (Text (Text'First + I)) /= Scheme (Scheme'First + I))
      then
         return;
      end if;
      declare
         Rest : constant Positive := Text'First + Scheme'Length;
         Ends : Natural := Text'Last;   --  of the authority
      begin
         for I in Rest .. Text'Last loop
            if Text (I) in '/' | '?' | '#' then
               Ends := I - 1;
               exit;
            end if;
         end loop;
         Set_Authority (Into, Text (Rest .. Ends), Ok);
         if Ok then
            Set_Path (Into, Text (Ends + 1 .. Text'Last), Ok);
         end if;
      end;
   end Parse;

   procedure Resolve (Base : URL; Location : String; Into : out URL; Ok : out Boolean) is
   begin
      if Location'Length >= 2 and then Location (Location'First .. Location'First + 1) = "//" then
         Parse ("https:" & Location, Into, Ok);
      elsif Location'Length >= 1 and then Location (Location'First) = '/' then
         Into := Base;
         Set_Path (Into, Location, Ok);
      else
         Parse (Location, Into, Ok);   --  only https: is taken
      end if;
   end Resolve;

end Nuntius.URLs;
