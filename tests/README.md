# DecoyGuard Tests

Run `Run Tests.bat` from the repository root to compile and run the unit and read-only Windows API smoke tests in `LogicTests.cs`.

Uses Windows' built-in .NET Framework 4.x `csc.exe` with no external dependencies.

`LiveTests.cs` runs the real engine with a harmless fake intruder. It changes system settings, so it only runs on GitHub's throwaway Windows machines.
