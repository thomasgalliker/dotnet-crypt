using System.Formats.Tar;
using Crypt.Internals;

namespace Crypt
{
    public static partial class CryptoHelper
    {
        /// <summary>
        /// Encrypts a file or folder using the default options.
        /// </summary>
        public static Task<string> EncryptFileAsync(string inputPath, string? outputPath, string password, CancellationToken cancellationToken = default)
        {
            return EncryptFileAsync(inputPath, outputPath, password, EncryptionOptions.Default, cancellationToken);
        }

        /// <summary>
        /// Encrypts a file or folder. A folder is packed into a tar archive and encrypted into a single file,
        /// so file names and folder layout are hidden as well.
        /// </summary>
        /// <param name="inputPath">The file or folder to encrypt.</param>
        /// <param name="outputPath">The encrypted file to write, or <c>null</c> to append <see cref="FileExtension"/> to <paramref name="inputPath"/>.</param>
        /// <param name="password">The password.</param>
        /// <param name="options">The options.</param>
        /// <param name="cancellationToken">The cancellation token.</param>
        /// <returns>The full path of the encrypted file.</returns>
        /// <exception cref="FileNotFoundException"><paramref name="inputPath"/> does not exist.</exception>
        /// <exception cref="IOException">The output exists and <see cref="EncryptionOptions.Overwrite"/> is not set.</exception>
        public static async Task<string> EncryptFileAsync(
            string inputPath, string? outputPath, string password, EncryptionOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
            ArgumentException.ThrowIfNullOrEmpty(password);
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();

            var source = FileSystemHelper.NormalizePath(inputPath);
            var isDirectory = Directory.Exists(source);
            if (!isDirectory && !File.Exists(source))
            {
                throw new FileNotFoundException($"'{inputPath}' does not exist.", inputPath);
            }

            var target = outputPath is null ? GetDefaultEncryptedPath(source) : FileSystemHelper.NormalizePath(outputPath);
            if (isDirectory && FileSystemHelper.IsSameOrInside(target, source))
            {
                throw new ArgumentException("The output must not be inside the folder that is encrypted.", nameof(outputPath));
            }

            FileSystemHelper.EnsureFileTargetIsWritable(target, options.Overwrite);

            Func<Stream, CancellationToken, Task> writeContent = isDirectory
                ? (stream, ct) => TarFile.CreateFromDirectoryAsync(source, stream, includeBaseDirectory: false, ct)
                : (stream, ct) => FileSystemHelper.CopyFileAsync(source, stream, ct);
            var contentKind = isDirectory ? ContentKind.Directory : ContentKind.File;

            await FileSystemHelper.WriteFileAtomicallyAsync(
                target,
                stream => EncryptCoreAsync(stream, password, contentKind, options, writeContent, cancellationToken),
                cancellationToken).ConfigureAwait(false);

            return target;
        }

        /// <summary>
        /// Decrypts an encrypted file or folder using the default options.
        /// </summary>
        public static Task<string> DecryptFileAsync(string inputPath, string? outputPath, string password, CancellationToken cancellationToken = default)
        {
            return DecryptFileAsync(inputPath, outputPath, password, EncryptionOptions.Default, cancellationToken);
        }

        /// <summary>
        /// Decrypts an encrypted file. Whether a file or a folder is restored is stored in the encrypted file.
        /// Output is written to a temporary file or folder first and only moved into place once everything was
        /// authenticated, so no partial output is left behind if anything fails.
        /// </summary>
        /// <param name="inputPath">The encrypted file.</param>
        /// <param name="outputPath">The file or folder to restore, or <c>null</c> to strip <see cref="FileExtension"/> from <paramref name="inputPath"/>.</param>
        /// <param name="password">The password.</param>
        /// <param name="options">The options. Only <see cref="EncryptionOptions.Overwrite"/> is used.</param>
        /// <param name="cancellationToken">The cancellation token.</param>
        /// <returns>The full path of the restored file or folder.</returns>
        /// <exception cref="ArgumentException"><paramref name="outputPath"/> is <c>null</c> and <paramref name="inputPath"/> does not end with <see cref="FileExtension"/>.</exception>
        /// <exception cref="InvalidPasswordException">The password is wrong.</exception>
        /// <exception cref="InvalidEncryptedDataException">The input is not encrypted with dotnet-crypt or was modified.</exception>
        /// <exception cref="IOException">The output exists and <see cref="EncryptionOptions.Overwrite"/> is not set.</exception>
        public static async Task<string> DecryptFileAsync(
            string inputPath, string? outputPath, string password, EncryptionOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
            ArgumentException.ThrowIfNullOrEmpty(password);
            ArgumentNullException.ThrowIfNull(options);

            var source = FileSystemHelper.NormalizePath(inputPath);
            if (!File.Exists(source))
            {
                throw new FileNotFoundException($"'{inputPath}' does not exist.", inputPath);
            }

            var target = GetDecryptTarget(source, outputPath);

            await using var input = FileSystemHelper.OpenRead(source);
            await using var cipherStream = await CipherStream.CreateDecryptorAsync(input, password, cancellationToken).ConfigureAwait(false);

            if (cipherStream.ContentKind == ContentKind.Directory)
            {
                await FileSystemHelper.ExtractDirectoryAtomicallyAsync(cipherStream, target, options.Overwrite, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                FileSystemHelper.EnsureFileTargetIsWritable(target, options.Overwrite);
                await FileSystemHelper.WriteFileAtomicallyAsync(target, stream => cipherStream.CopyToAsync(stream, cancellationToken), cancellationToken).ConfigureAwait(false);
            }

            return target;
        }

        /// <summary>
        /// Returns the default path of the encrypted file: <paramref name="path"/> + <see cref="FileExtension"/>.
        /// </summary>
        public static string GetDefaultEncryptedPath(string path)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(path);

            return FileSystemHelper.NormalizePath(path) + FileExtension;
        }

        /// <summary>
        /// Returns <paramref name="path"/> without <see cref="FileExtension"/>.
        /// </summary>
        /// <returns><c>false</c> if <paramref name="path"/> does not end with <see cref="FileExtension"/>.</returns>
        public static bool TryGetDefaultDecryptedPath(string path, out string decryptedPath)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(path);

            var normalizedPath = FileSystemHelper.NormalizePath(path);
            var fileName = Path.GetFileName(normalizedPath);
            if (fileName.Length > FileExtension.Length && fileName.EndsWith(FileExtension, StringComparison.OrdinalIgnoreCase))
            {
                decryptedPath = normalizedPath[..^FileExtension.Length];
                return true;
            }

            decryptedPath = string.Empty;
            return false;
        }

        private static string GetDecryptTarget(string source, string? outputPath)
        {
            if (outputPath is not null)
            {
                return FileSystemHelper.NormalizePath(outputPath);
            }

            if (TryGetDefaultDecryptedPath(source, out var target))
            {
                return target;
            }

            throw new ArgumentException($"'{source}' does not end with '{FileExtension}', so the output path must be given.", nameof(outputPath));
        }
    }
}
