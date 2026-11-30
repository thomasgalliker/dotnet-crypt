namespace Crypt
{
    /// <summary>
    /// Raised when the input is not data encrypted by dotnet-crypt,
    /// or when it was modified, truncated or reordered.
    /// </summary>
    public sealed class InvalidEncryptedDataException : EncryptionException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidEncryptedDataException"/> class.
        /// </summary>
        public InvalidEncryptedDataException(string message)
            : base(message)
        {
        }
    }
}
