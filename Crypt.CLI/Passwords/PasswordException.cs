namespace Crypt.CLI.Passwords
{
    /// <summary>
    /// Raised when no usable password could be obtained.
    /// </summary>
    public sealed class PasswordException : Exception
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="PasswordException"/> class.
        /// </summary>
        public PasswordException(string message)
            : base(message)
        {
        }
    }
}
