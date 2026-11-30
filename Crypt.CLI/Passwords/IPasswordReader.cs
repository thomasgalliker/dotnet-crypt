namespace Crypt.CLI.Passwords
{
    /// <summary>
    /// Reads a password from the user.
    /// </summary>
    public interface IPasswordReader
    {
        /// <summary>
        /// <c>true</c> if the password is typed on a keyboard (hidden), <c>false</c> if it is read
        /// from redirected input such as a pipe or an IDE console.
        /// </summary>
        bool IsInteractive { get; }

        /// <summary>
        /// Shows <paramref name="prompt"/> and reads one password.
        /// </summary>
        /// <returns>The password, or <c>null</c> if no input is available.</returns>
        string? ReadPassword(string prompt);
    }
}
