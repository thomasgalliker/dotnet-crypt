using Crypt.Internals;

namespace Crypt
{
    /// <summary>
    /// Encrypts and decrypts streams, files and folders with a password.
    /// </summary>
    /// <remarks>
    /// The password is stretched with PBKDF2-HMAC-SHA256. Data is encrypted in 64 KiB chunks with the
    /// <see cref="CipherAlgorithm"/> chosen in <see cref="EncryptionOptions.Cipher"/>; every chunk is authenticated,
    /// so modified, truncated or reordered data is detected.
    /// </remarks>
    /// <example>
    /// <code>
    /// var options = new EncryptionOptions { Cipher = CipherAlgorithm.ChaCha20Poly1305 };
    /// var encryptedPath = await CryptoHelper.EncryptFileAsync("secrets", null, "password", options); // secrets.encrypted
    /// var restoredPath = await CryptoHelper.DecryptFileAsync(encryptedPath, null, "password");       // secrets
    ///
    /// await CryptoHelper.EncryptStreamAsync(plainStream, encryptedStream, "password");
    /// await CryptoHelper.DecryptStreamAsync(encryptedStream, plainStream, "password");
    /// </code>
    /// </example>
    public static partial class CryptoHelper
    {
        /// <summary>
        /// The file extension that is appended to encrypted files and folders.
        /// </summary>
        public const string FileExtension = ".encrypted";

        /// <summary>
        /// Encrypts everything from <paramref name="input"/> into <paramref name="output"/> using the default options.
        /// Neither stream is disposed.
        /// </summary>
        public static Task EncryptStreamAsync(Stream input, Stream output, string password, CancellationToken cancellationToken = default)
        {
            return EncryptStreamAsync(input, output, password, EncryptionOptions.Default, cancellationToken);
        }

        /// <summary>
        /// Encrypts everything from <paramref name="input"/> into <paramref name="output"/>. Neither stream is disposed.
        /// </summary>
        /// <exception cref="ArgumentException">The password is empty or the options are invalid.</exception>
        public static Task EncryptStreamAsync(Stream input, Stream output, string password, EncryptionOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(input);

            return EncryptCoreAsync(output, password, ContentKind.File, options, input.CopyToAsync, cancellationToken);
        }

        /// <summary>
        /// Decrypts <paramref name="input"/> into <paramref name="output"/>. Neither stream is disposed.
        /// </summary>
        /// <remarks>
        /// Each chunk is authenticated before it is written, but an error can still occur after some
        /// chunks were written. Discard the output if this method throws.
        /// </remarks>
        /// <exception cref="InvalidPasswordException">The password is wrong.</exception>
        /// <exception cref="InvalidEncryptedDataException">The input is not encrypted with dotnet-crypt, contains a folder, or was modified.</exception>
        public static async Task DecryptStreamAsync(Stream input, Stream output, string password, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);
            ArgumentException.ThrowIfNullOrEmpty(password);

            await using var cipherStream = await CipherStream.CreateDecryptorAsync(input, password, cancellationToken).ConfigureAwait(false);
            if (cipherStream.ContentKind != ContentKind.File)
            {
                throw new InvalidEncryptedDataException("The input contains an encrypted folder. Use DecryptFileAsync to restore it.");
            }

            await cipherStream.CopyToAsync(output, cancellationToken).ConfigureAwait(false);
        }

        private static async Task EncryptCoreAsync(
            Stream output,
            string password,
            ContentKind contentKind,
            EncryptionOptions options,
            Func<Stream, CancellationToken, Task> writeContent,
            CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(output);
            ArgumentException.ThrowIfNullOrEmpty(password);
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();

            await using var cipherStream = await CipherStream.CreateEncryptorAsync(
                output, password, contentKind, options.Cipher, options.Iterations, FormatConstants.DefaultChunkSize, cancellationToken).ConfigureAwait(false);

            await writeContent(cipherStream, cancellationToken).ConfigureAwait(false);
            await cipherStream.FinishAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}
