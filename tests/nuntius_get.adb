--  nuntius_get URL FILE: fetches URL into FILE and says how it went.
with Ada.Command_Line;        use Ada.Command_Line;
with Ada.Strings.Unbounded;   use Ada.Strings.Unbounded;
with Ada.Text_IO;             use Ada.Text_IO;
with Nuntius.Client;          use Nuntius.Client;

procedure Nuntius_Get is
   Answer : Result;
begin
   if Argument_Count /= 2 then
      Put_Line ("nuntius_get URL FILE");
      Set_Exit_Status (Ada.Command_Line.Failure);
      return;
   end if;
   Get_To_File (Argument (1), Argument (2), 64 * 1024 * 1024, 30.0, Answer);
   Put_Line (Answer.What'Image & (if Answer.Status /= 0 then Answer.Status'Image else "")
             & (if Length (Answer.Detail) > 0 then ": " & To_String (Answer.Detail) else ""));
   if Answer.What /= Fetched then
      Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Nuntius_Get;
