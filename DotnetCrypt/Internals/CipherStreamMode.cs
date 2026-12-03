namespace Crypt.Internals
{
    /// <summary>
    /// The direction of a <see cref="CipherStream"/>.
    /// </summary>
    internal enum CipherStreamMode
    {
        /// <summary>
        /// Write-only; encrypts written plaintext into the inner stream.
        /// </summary>
        Encrypt,

        /// <summary>
        /// Read-only; decrypts the inner stream.
        /// </summary>
        Decrypt,
    }
}
