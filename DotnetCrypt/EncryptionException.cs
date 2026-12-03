namespace Crypt
{
    /// <summary>
    /// Base class of all errors raised while encrypting or decrypting.
    /// </summary>
    public class EncryptionException : Exception
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="EncryptionException"/> class.
        /// </summary>
        public EncryptionException(string message)
            : base(message)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="EncryptionException"/> class.
        /// </summary>
        public EncryptionException(string message, Exception? innerException)
            : base(message, innerException)
        {
        }
    }
}
