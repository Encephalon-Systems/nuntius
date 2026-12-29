--  Fetching over HTTPS.
--
--  Nuntius.URLs reads addresses, Nuntius.HTTP reads answers, and Get
--  (below) fetches: the name looked up, a connection with time limits,
--  Sigillum's handshake checked against the system's trusted roots, then
--  HTTP/1.1, following up to five redirects, https: only.
with Ada.Strings.Unbounded;
with Ada.Unchecked_Deallocation;
with Sigillum;

package Nuntius.Client is

   type Outcome is
     (Fetched,
      Bad_Address,         --  not an https: address Nuntius reads
      No_Such_Host,        --  the name has no address
      Unreachable,         --  no connection could be made
      Timed_Out,
      Untrusted,           --  the server's certificate was refused (see Detail)
      Secure_Failed,       --  the TLS handshake or a record failed (see Detail)
      Refused,             --  the server answered, but not 200 (see Status)
      Too_Many_Redirects,
      Too_Large,           --  the answer is larger than allowed
      Malformed,           --  the answer is not HTTP/1.1 Nuntius reads
      Cut_Short,           --  the connection ended before the whole answer
      Not_Saved);          --  the file could not be written

   type Result is record
      What   : Outcome := Malformed;
      Status : Natural := 0;   --  the HTTP status, once one came
      Detail : Ada.Strings.Unbounded.Unbounded_String;
   end record;

   --  Fetches URL into the file Path (written whole or not at all: aside,
   --  then renamed), at most Max_Bytes of body, within Seconds in all.
   procedure Get_To_File (URL, Path : String; Max_Bytes : Natural; Seconds : Duration; Answer : out Result);

   type Bytes is access Sigillum.Byte_Array;
   procedure Free is new Ada.Unchecked_Deallocation (Sigillum.Byte_Array, Bytes);

   --  Fetches URL into memory, as a browser holds a picture: Data is the
   --  whole body (at most Max_Bytes) when Answer.What is Fetched, else
   --  null. The caller frees it.
   procedure Get (URL : String; Max_Bytes : Natural; Seconds : Duration; Answer : out Result; Data : out Bytes);

      --  The name sent as User-Agent: generic, and the same for everyone.
   User_Agent : constant String := "Nuntius/0.1";

end Nuntius.Client;
