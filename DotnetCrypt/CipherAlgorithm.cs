namespace Crypt
{
    /// <summary>
    /// The authenticated encryption algorithms that can be used to encrypt data.
    /// The value is stored in the header of every encrypted file, so decryption picks the right one automatically.
    /// </summary>
    public enum CipherAlgorithm : byte
    {
        /// <summary>
        /// AES with a 128-bit key in Galois/Counter Mode.
        /// </summary>
        Aes128Gcm = 1,

        /// <summary>
        /// AES with a 192-bit key in Galois/Counter Mode.
        /// </summary>
        Aes192Gcm = 2,

        /// <summary>
        /// AES with a 256-bit key in Galois/Counter Mode (default).
        /// </summary>
        Aes256Gcm = 3,

        /// <summary>
        /// ChaCha20 stream cipher with Poly1305 authenticator (256-bit key).
        /// Fast on hardware without AES instructions.
        /// </summary>
        ChaCha20Poly1305 = 4,
    }
}
