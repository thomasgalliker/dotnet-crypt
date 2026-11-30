namespace Crypt
{
    /// <summary>
    /// Raised when encrypted data cannot be opened with the given password.
    /// </summary>
    /// <remarks>
    /// A damaged salt or password check in the header looks exactly like a wrong password,
    /// so this exception can also mean that the header was modified.
    /// </remarks>
    public sealed class InvalidPasswordException : EncryptionException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidPasswordException"/> class.
        /// </summary>
        public InvalidPasswordException()
            : base("The password is wrong or the file header is damaged.")
        {
        }
    }
}
