--  Addresses Nuntius fetches: https: only, read strictly.
--
--     https://host[:port][/path][?query][#fragment]
--
--  The host is a DNS name in ASCII (an international name comes in its
--  xn-- form), lowered; no user name or password, no IP literal in
--  brackets. The fragment is not sent. Spaces and bytes past ASCII in
--  the path are percent-encoded; anything else is sent as written.
package Nuntius.URLs with SPARK_Mode is

   Max_Host : constant := 253;
   Max_Path : constant := 4_096;

   type URL is record
      Host        : String (1 .. Max_Host) := [others => ' '];
      Host_Length : Natural range 0 .. Max_Host := 0;
      Port        : Positive range 1 .. 65_535 := 443;
      Path        : String (1 .. Max_Path) := [others => ' '];   --  with the query, starting with '/'
      Path_Length : Natural range 0 .. Max_Path := 0;
   end record;

   procedure Parse (Text : String; Into : out URL; Ok : out Boolean)
   with Pre => Text'Last < Integer'Last;

   --  Where a Location answer leads from Base: an https: address, or a
   --  path on the same host (beginning with '/', or "//host...").
   procedure Resolve (Base : URL; Location : String; Into : out URL; Ok : out Boolean)
   with Pre => Location'Length <= Max_Path and then Location'Last < Integer'Last;

   function Host (U : URL) return String is (U.Host (1 .. U.Host_Length));
   function Path (U : URL) return String is (U.Path (1 .. U.Path_Length));

end Nuntius.URLs;
