package body Nuntius.HTTP with SPARK_Mode is

   CR : constant Byte := 13;
   LF : constant Byte := 10;

   function Lower (C : Character) return Character is
     (if C in 'A' .. 'Z' then Character'Val (Character'Pos (C) + 32) else C);

   function Same_Name (A, B : String) return Boolean is
     (A'Length = B'Length and then (for all I in 0 .. A'Length - 1 => Lower (A (A'First + I)) = B (B'First + I)));

   procedure Break (R : in out Reader; Why : Problem) is
   begin
      R.Phase := Broken;
      R.Fault := Why;
   end Break;

   procedure Start (R : out Reader; Max_Body : Natural) is
   begin
      R := (others => <>);
      R.Max_Body := Max_Body;
   end Start;

   --  Text without the spaces and tabs around it.
   function Trim (Text : String) return String
   with Pre => Text'Last < Integer'Last
   is
      First : Natural := 0;             --  offsets: the text kept is First .. Last - 1
      Last  : Natural := Text'Length;
   begin
      while First < Last and then Text (Text'First + First) in ' ' | ASCII.HT loop
         pragma Loop_Invariant (Last = Text'Length and then First < Last);
         pragma Loop_Variant (Increases => First);
         First := First + 1;
      end loop;
      while Last > First and then Text (Text'First + Last - 1) in ' ' | ASCII.HT loop
         pragma Loop_Invariant (First < Last and then Last <= Text'Length);
         pragma Loop_Variant (Decreases => Last);
         Last := Last - 1;
      end loop;
      return Text (Text'First + First .. Text'First + Last - 1);
   end Trim;

   function Digit (C : Character) return Natural is (Character'Pos (C) - Character'Pos ('0'))
   with Pre => C in '0' .. '9';

   --  The whole head is in R.Head (1 .. Head_Size), ending in CR LF CR LF.
   procedure Read_Head (R : in out Reader) is
      H          : constant String := R.Head (1 .. R.Head_Size);
      Line_Start : Positive := 1;
      First_Line : Boolean := True;
      Length     : Long_Long_Integer := -1;   --  from Content-Length; -1 for none
      Chunking   : Boolean := False;
      Coded      : Boolean := False;          --  a transfer coding not asked for
      Ok         : Boolean;

      --  The status line, "HTTP/1.1 200 Reason": its code into R.Code.
      procedure Read_Status (Line : String; Ok : out Boolean) is
      begin
         Ok := Line'Length >= 12 and then Line (Line'First .. Line'First + 6) = "HTTP/1."
           and then Line (Line'First + 7) in '0' | '1' and then Line (Line'First + 8) = ' '
           and then (for all I in 9 .. 11 => Line (Line'First + I) in '0' .. '9')
           and then (Line'Length = 12 or else Line (Line'First + 12) = ' ');
         if Ok then
            R.Code := 100 * Digit (Line (Line'First + 9)) + 10 * Digit (Line (Line'First + 10))
              + Digit (Line (Line'First + 11));
         end if;
      end Read_Status;

      --  A Content-Length value: digits only, at most 15 of them, and the
      --  same as any length given before it.
      procedure Read_Length (Value : String; Ok : out Boolean) is
         V : Long_Long_Integer := 0;
      begin
         Ok := Value'Length in 1 .. 15 and then (for all C of Value => C in '0' .. '9');
         if not Ok then
            return;
         end if;
         for C of Value loop
            pragma Loop_Invariant (V in 0 .. 10**15 - 1);   --  for the prover
            V := (V * 10 + Long_Long_Integer (Digit (C))) mod 10**15;
         end loop;
         Ok := Length < 0 or else Length = V;   --  two lengths that differ are refused
         Length := V;
      end Read_Length;

      --  One header line, "Name: value". Only the three that decide how the
      --  body is read, and where a redirect points, are kept.
      procedure Read_Header (Line : String; Ok : out Boolean)
      with Pre => Line'Last < Integer'Last   --  for the prover: Line is a slice of the head
      is
         Colon : Natural := 0;
      begin
         for I in Line'Range loop
            pragma Loop_Invariant (Colon = 0);   --  for the prover
            if Line (I) = ':' then
               Colon := I;
               exit;
            end if;
         end loop;
         --  No name, or space before the colon: refused, as a way to smuggle.
         Ok := Colon > Line'First and then Colon <= Line'Last and then Line (Colon - 1) not in ' ' | ASCII.HT;
         if not Ok then
            return;
         end if;
         declare
            Name  : constant String := Line (Line'First .. Colon - 1);
            Value : constant String := Trim (Line (Colon + 1 .. Line'Last));
         begin
            if Same_Name (Name, "content-length") then
               Read_Length (Value, Ok);
            elsif Same_Name (Name, "transfer-encoding") then
               if Same_Name (Value, "chunked") and then not Chunking and then not Coded then
                  Chunking := True;
               else
                  Coded := True;   --  gzip and the rest: not asked for, not read
               end if;
            elsif Same_Name (Name, "location") then
               Ok := Value'Length <= Max_Location;
               if Ok then
                  R.Where (1 .. Value'Length) := Value;
                  R.Where_Size := Value'Length;
               end if;
            end if;
         end;
      end Read_Header;

      --  How the body is read, from what the head said.
      procedure Choose_Body is
      begin
         R.Phase := Reading_Body;
         if R.Code in 204 | 304 then
            R.Kind := No_Body;
            R.Phase := Done;
         elsif Chunking then
            R.Kind := Chunked;
            R.Step := Size;
            R.Remaining := 0;
         elsif Length >= 0 then
            if Length > Long_Long_Integer (R.Max_Body) then
               Break (R, Too_Large);
               return;
            end if;
            R.Kind := By_Length;
            R.Remaining := Length;
            if Length = 0 then
               R.Phase := Done;
            end if;
         else
            R.Kind := Until_Close;
         end if;
      end Choose_Body;

   begin
      R.Where_Size := 0;
      while Line_Start <= H'Last loop
         declare
            Line_End : Natural := Line_Start;   --  the CR
         begin
            while Line_End < H'Last and then not (H (Line_End) = ASCII.CR and then H (Line_End + 1) = ASCII.LF) loop
               Line_End := Line_End + 1;
            end loop;
            if Line_End >= H'Last then
               Break (R, Malformed);
               return;
            end if;
            declare
               Line : constant String := H (Line_Start .. Line_End - 1);
            begin
               if First_Line then
                  Read_Status (Line, Ok);
                  First_Line := False;
               elsif Line'Length = 0 then
                  exit;   --  the end of the head
               elsif Line (Line'First) in ' ' | ASCII.HT then
                  Ok := False;   --  a folded header: obsolete, and a way to smuggle
               else
                  Read_Header (Line, Ok);
               end if;
               if not Ok then
                  Break (R, Malformed);
                  return;
               end if;
            end;
            Line_Start := Line_End + 2;
         end;
      end loop;

      if Coded or else (Chunking and then Length >= 0) then
         Break (R, Malformed);
         return;
      end if;
      if R.Code in 100 .. 199 then
         R.Head_Size := 0;   --  an interim answer: the real one follows
         return;
      end if;
      Choose_Body;
   end Read_Head;

   procedure Feed (R : in out Reader; Data : Byte_Array; Used : out Natural; Output : out Byte_Array;
                   Length : out Natural) is
      Room : constant Natural := Output'Length;

      --  One body byte out; False if the limit is passed.
      procedure Give (B : Byte) is
      begin
         if R.Got >= R.Max_Body then
            Break (R, Too_Large);
            return;
         end if;
         if Length >= Room then
            return;   --  never: Feed stops while Output is full
         end if;
         Output (Output'First + Length) := B;
         Length := Length + 1;
         R.Got := R.Got + 1;
      end Give;

      function Hex (B : Byte) return Integer is
        (case Character'Val (B) is
            when '0' .. '9' => Integer (B) - Character'Pos ('0'),
            when 'a' .. 'f' => Integer (B) - Character'Pos ('a') + 10,
            when 'A' .. 'F' => Integer (B) - Character'Pos ('A') + 10,
            when others => -1);
   begin
      Used := 0;
      Length := 0;
      Output := [others => 0];
      while Used < Data'Length and then R.Phase in Reading_Head | Reading_Body loop
         pragma Loop_Invariant (Length <= Room and then Used < Data'Length);
         exit when R.Phase = Reading_Body and then Length = Room;
         declare
            B : constant Byte := Data (Data'First + Used);
         begin
            Used := Used + 1;
            if R.Phase = Reading_Head then
               if R.Head_Size = Max_Head then
                  Break (R, Too_Large);
               else
                  R.Head_Size := R.Head_Size + 1;
                  R.Head (R.Head_Size) := Character'Val (B);
                  if R.Head_Size >= 4
                    and then R.Head (R.Head_Size - 3 .. R.Head_Size) = ASCII.CR & ASCII.LF & ASCII.CR & ASCII.LF
                  then
                     Read_Head (R);
                  end if;
               end if;
            else
               case R.Kind is
                  when By_Length =>
                     Give (B);
                     if R.Remaining > 0 then
                        R.Remaining := R.Remaining - 1;
                     end if;
                     if R.Remaining = 0 and then R.Phase = Reading_Body then
                        R.Phase := Done;
                     end if;
                  when Until_Close =>
                     Give (B);
                  when Chunked =>
                     case R.Step is
                        when Size =>
                           if Hex (B) >= 0 then
                              if R.Remaining > 2**40 then
                                 Break (R, Too_Large);
                              else
                                 R.Remaining := R.Remaining * 16 + Long_Long_Integer (Hex (B));
                              end if;
                           elsif B = Character'Pos (';') then
                              R.Step := Extension;
                           elsif B = CR then
                              R.Step := Size_LF;
                           else
                              Break (R, Malformed);
                           end if;
                        when Extension =>
                           if B = CR then
                              R.Step := Size_LF;
                           end if;
                        when Size_LF =>
                           if B /= LF then
                              Break (R, Malformed);
                           elsif R.Remaining = 0 then
                              R.Step := Trailer;
                              R.Line_Bytes := 0;
                           else
                              R.Step := In_Data;
                           end if;
                        when In_Data =>
                           Give (B);
                           if R.Remaining > 0 then
                              R.Remaining := R.Remaining - 1;
                           end if;
                           if R.Remaining = 0 then
                              R.Step := Data_CR;
                           end if;
                        when Data_CR =>
                           if B = CR then
                              R.Step := Data_LF;
                           else
                              Break (R, Malformed);
                           end if;
                        when Data_LF =>
                           if B = LF then
                              R.Step := Size;
                           else
                              Break (R, Malformed);
                           end if;
                        when Trailer =>
                           if B = CR then
                              R.Step := Trailer_LF;
                           elsif R.Line_Bytes >= Max_Head then
                              Break (R, Too_Large);
                           else
                              R.Line_Bytes := R.Line_Bytes + 1;
                           end if;
                        when Trailer_LF =>
                           if B /= LF then
                              Break (R, Malformed);
                           elsif R.Line_Bytes = 0 then
                              R.Phase := Done;   --  the empty line after the trailers
                           else
                              R.Line_Bytes := 0;
                              R.Step := Trailer;
                           end if;
                     end case;
                  when None_Yet | No_Body =>
                     Break (R, Malformed);
               end case;
            end if;
         end;
      end loop;
   end Feed;

   procedure Closed (R : in out Reader) is
   begin
      if R.Phase = Reading_Body and then R.Kind = Until_Close then
         R.Phase := Done;
      elsif R.Phase in Reading_Head | Reading_Body then
         Break (R, Cut_Short);
      end if;
   end Closed;

end Nuntius.HTTP;
