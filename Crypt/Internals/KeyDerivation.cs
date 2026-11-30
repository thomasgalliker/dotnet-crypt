using System.Security.Cryptography;

namespace Crypt.Internals
{
    /// <summary>
    /// Derives the encryption key and the password check value from a password.
    /// </summary>
    /// <remarks>
    /// PBKDF2-HMAC-SHA256 stretches the password into a 32-byte master key. HKDF-Expand then derives
    /// two independent values from it: the cipher key and a 16-byte password check that is stored
    /// in the header, so a wrong password can be told apart from damaged data.
    /// </remarks>
    internal static class KeyDerivation
    {
        /// <summary>
        /// Derives the keys. The caller must clear <c>EncryptionKey</c> with
        /// <see cref="CryptographicOperations.ZeroMemory"/> when done.
        /// </summary>
        internal static (byte[] EncryptionKey, byte[] PasswordCheck) Derive(string password, byte[] salt, int iterations, int keySize)
        {
            Span<byte> masterKey = stackalloc byte[FormatConstants.MasterKeySize];
            try
            {
                Rfc2898DeriveBytes.Pbkdf2(password, salt, masterKey, iterations, HashAlgorithmName.SHA256);

                var encryptionKey = new byte[keySize];
                HKDF.Expand(HashAlgorithmName.SHA256, masterKey, encryptionKey, FormatConstants.EncryptionKeyInfo);

                var passwordCheck = new byte[FormatConstants.PasswordCheckSize];
                HKDF.Expand(HashAlgorithmName.SHA256, masterKey, passwordCheck, FormatConstants.PasswordCheckInfo);

                return (encryptionKey, passwordCheck);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(masterKey);
            }
        }
    }
}
