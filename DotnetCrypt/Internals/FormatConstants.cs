namespace Crypt.Internals
{
    /// <summary>
    /// Sizes and identifiers of the dotnet-crypt file format.
    /// </summary>
    internal static class FormatConstants
    {
        internal const byte FormatVersion = 1;
        internal const byte KdfPbkdf2Sha256 = 1;

        internal const int SaltSize = 16;
        internal const int MasterKeySize = 32;
        internal const int PasswordCheckSize = 16;
        internal const int NoncePrefixSize = 7;
        internal const int NonceSize = 12;
        internal const int TagSize = 16;

        internal const int DefaultChunkSize = 64 * 1024;
        internal const int MaxChunkSize = 16 * 1024 * 1024;

        internal static ReadOnlySpan<byte> Magic => "DCRY"u8;
        internal static ReadOnlySpan<byte> EncryptionKeyInfo => "dotnet-crypt v1 encryption key"u8;
        internal static ReadOnlySpan<byte> PasswordCheckInfo => "dotnet-crypt v1 password check"u8;

        /// <summary>
        /// Returns the key size in bytes of <paramref name="cipher"/>.
        /// </summary>
        internal static int GetKeySize(CipherAlgorithm cipher)
        {
            return cipher switch
            {
                CipherAlgorithm.Aes128Gcm => 16,
                CipherAlgorithm.Aes192Gcm => 24,
                CipherAlgorithm.Aes256Gcm => 32,
                CipherAlgorithm.ChaCha20Poly1305 => 32,
                _ => throw new ArgumentOutOfRangeException(nameof(cipher), cipher, "Unknown cipher algorithm."),
            };
        }
    }
}
