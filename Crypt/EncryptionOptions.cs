namespace Crypt
{
    /// <summary>
    /// Options for <see cref="CryptoHelper"/>.
    /// </summary>
    public sealed record EncryptionOptions
    {
        /// <summary>
        /// The default number of PBKDF2 iterations (OWASP recommendation for PBKDF2-HMAC-SHA256).
        /// </summary>
        public const int DefaultIterations = 600_000;

        /// <summary>
        /// The smallest number of PBKDF2 iterations that is accepted.
        /// </summary>
        public const int MinIterations = 1_000;

        /// <summary>
        /// The largest number of PBKDF2 iterations that is accepted.
        /// This also limits how much work a crafted file can make the decryptor do.
        /// </summary>
        public const int MaxIterations = 10_000_000;

        /// <summary>
        /// The default options.
        /// </summary>
        public static EncryptionOptions Default { get; } = new EncryptionOptions();

        /// <summary>
        /// The cipher used when encrypting. Decryption always uses the cipher stored in the file.
        /// Default: <see cref="CipherAlgorithm.Aes256Gcm"/>.
        /// </summary>
        public CipherAlgorithm Cipher { get; init; } = CipherAlgorithm.Aes256Gcm;

        /// <summary>
        /// The number of PBKDF2 iterations used when encrypting, between <see cref="MinIterations"/> and <see cref="MaxIterations"/>.
        /// Decryption always uses the value stored in the file. Default: <see cref="DefaultIterations"/>.
        /// </summary>
        public int Iterations { get; init; } = DefaultIterations;

        /// <summary>
        /// Replace the output file or folder if it already exists. Only used by the file methods. Default: <c>false</c>.
        /// </summary>
        public bool Overwrite { get; init; }

        internal void Validate()
        {
            if (!Enum.IsDefined(this.Cipher))
            {
                throw new ArgumentOutOfRangeException(nameof(this.Cipher), this.Cipher, "Unknown cipher algorithm.");
            }

            ArgumentOutOfRangeException.ThrowIfLessThan(this.Iterations, MinIterations, nameof(this.Iterations));
            ArgumentOutOfRangeException.ThrowIfGreaterThan(this.Iterations, MaxIterations, nameof(this.Iterations));
        }
    }
}
