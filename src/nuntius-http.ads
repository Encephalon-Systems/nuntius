--  An HTTP/1.1 answer (RFC 9112), read in pieces as it comes: the status
--  line and headers, then the body, by Content-Length, chunked, or until
--  the connection closes. Strict where a lax reader could be misled:
--  folded headers, two different lengths, a length beside chunking, a
--  transfer coding other than chunked (Nuntius asks for none) are refused.
with Sigillum; use Sigillum;

package Nuntius.HTTP with SPARK_Mode is

   Max_Head     : constant := 65_536;   --  status line and headers together
   Max_Location : constant := 4_096;

   type Stage is (Reading_Head, Reading_Body, Done, Broken);
   type Problem is (None, Malformed, Too_Large, Cut_Short);

   type Reader is private;

   --  Ready for an answer of at most Max_Body bytes of body. Head_Only is
   --  for an answer to HEAD, or one known to have no body.
   procedure Start (R : out Reader; Max_Body : Natural);

   --  Takes bytes from Data (Used of them) and puts body bytes in
   --  Output (Output'First .. Output'First + Length - 1). Fewer than all are
   --  used only when Output is full or the answer is Done or Broken.
   procedure Feed (R : in out Reader; Data : Byte_Array; Used : out Natural; Output : out Byte_Array;
                   Length : out Natural)
   with Pre => Output'Length > 0 and then Output'Last < Natural'Last and then Data'Last < Natural'Last;

   --  The connection closed (cleanly): a body read until the close is
   --  Done, anything unfinished is Broken (Cut_Short).
   procedure Closed (R : in out Reader);

   function Stage_Of (R : Reader) return Stage;
   function Why (R : Reader) return Problem;
   function Status (R : Reader) return Natural;        --  0 until the head is read
   function Location (R : Reader) return String;       --  "" if none
   function Body_So_Far (R : Reader) return Natural;

private

   type Body_Kind is (None_Yet, No_Body, By_Length, Chunked, Until_Close);
   type Chunk_Step is (Size, Extension, Size_LF, In_Data, Data_CR, Data_LF, Trailer, Trailer_LF);

   type Reader is record
      Phase      : Stage := Reading_Head;
      Fault      : Problem := None;
      Max_Body   : Natural := 0;
      Head       : String (1 .. Max_Head) := [others => ' '];
      Head_Size  : Natural range 0 .. Max_Head := 0;
      Code       : Natural range 0 .. 999 := 0;
      Where      : String (1 .. Max_Location) := [others => ' '];
      Where_Size : Natural range 0 .. Max_Location := 0;
      Kind       : Body_Kind := None_Yet;
      Remaining  : Long_Long_Integer range 0 .. 10**16 := 0;   --  of the body, or of this chunk
      Got        : Natural := 0;              --  body bytes given out
      Step       : Chunk_Step := Size;
      Line_Bytes : Natural := 0;              --  in the current trailer line
   end record;

   function Stage_Of (R : Reader) return Stage is (R.Phase);
   function Why (R : Reader) return Problem is (R.Fault);
   function Status (R : Reader) return Natural is (R.Code);
   function Location (R : Reader) return String is (R.Where (1 .. R.Where_Size));
   function Body_So_Far (R : Reader) return Natural is (R.Got);

end Nuntius.HTTP;
