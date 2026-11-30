namespace Crypt.CLI
{
    /// <summary>
    /// The exit codes returned by dotnet-crypt.
    /// </summary>
    public static class ExitCodes
    {
        /// <summary>
        /// The command completed successfully.
        /// </summary>
        public const int Success = 0;

        /// <summary>
        /// The command failed (invalid arguments, I/O error, damaged input, ...).
        /// </summary>
        public const int Error = 1;

        /// <summary>
        /// The password is wrong.
        /// </summary>
        public const int InvalidPassword = 2;
    }
}
