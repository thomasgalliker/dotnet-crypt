using System.Formats.Tar;

namespace Crypt.Internals
{
    /// <summary>
    /// File system helpers: path handling and writing output atomically via temporary files and folders.
    /// </summary>
    internal static class FileSystemHelper
    {
        private const int FileBufferSize = 81920;

        internal static FileStream OpenRead(string path)
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, FileBufferSize, FileOptions.Asynchronous);
        }

        internal static async Task CopyFileAsync(string source, Stream destination, CancellationToken cancellationToken)
        {
            await using var input = OpenRead(source);
            await input.CopyToAsync(destination, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Writes to a temporary file next to <paramref name="target"/> and moves it into place when <paramref name="write"/> succeeded.
        /// </summary>
        internal static async Task WriteFileAtomicallyAsync(string target, Func<Stream, Task> write, CancellationToken cancellationToken)
        {
            var tempFile = GetTempPath(target);
            try
            {
                var fileStreamOptions = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    Options = FileOptions.Asynchronous,
                    BufferSize = FileBufferSize,
                };

                await using (var stream = new FileStream(tempFile, fileStreamOptions))
                {
                    await write(stream).ConfigureAwait(false);
                    await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                }

                File.Move(tempFile, target, overwrite: true);
            }
            catch
            {
                DeleteQuietly(tempFile);
                throw;
            }
        }

        /// <summary>
        /// Extracts a tar archive into a temporary folder next to <paramref name="target"/> and moves it into place
        /// once the whole <paramref name="tarStream"/> was read.
        /// </summary>
        internal static async Task ExtractDirectoryAtomicallyAsync(Stream tarStream, string target, bool overwrite, CancellationToken cancellationToken)
        {
            if (File.Exists(target))
            {
                throw new IOException($"'{target}' is a file, but the encrypted data contains a folder.");
            }

            if (Directory.Exists(target) && !overwrite)
            {
                throw new IOException($"'{target}' already exists.");
            }

            var tempDirectory = GetTempPath(target);
            Directory.CreateDirectory(tempDirectory);
            try
            {
                // .NET 10 (seen with 10.0.9) throws ArgumentOutOfRangeException from TarFile's path escape check
                // when the destination contains a symbolic link (e.g. /tmp or /var on macOS). Extracting into
                // the resolved path avoids it. Not needed on .NET 11.
                await TarFile.ExtractToDirectoryAsync(tarStream, GetRealPath(tempDirectory), overwriteFiles: false, cancellationToken).ConfigureAwait(false);

                // The tar reader may stop before the end of the payload; reading on verifies the remaining chunks
                // including the final one, so truncated data is detected before anything is moved into place.
                await tarStream.CopyToAsync(Stream.Null, cancellationToken).ConfigureAwait(false);

                if (Directory.Exists(target))
                {
                    Directory.Delete(target, recursive: true);
                }

                Directory.Move(tempDirectory, target);
            }
            catch
            {
                DeleteQuietly(tempDirectory);
                throw;
            }
        }

        internal static void EnsureFileTargetIsWritable(string target, bool overwrite)
        {
            if (Directory.Exists(target))
            {
                throw new IOException($"'{target}' is a folder.");
            }

            if (File.Exists(target) && !overwrite)
            {
                throw new IOException($"'{target}' already exists.");
            }

            var directory = Path.GetDirectoryName(target);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }
        }

        internal static string NormalizePath(string path)
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        }

        internal static bool IsSameOrInside(string path, string directory)
        {
            var relativePath = Path.GetRelativePath(directory, path);
            return relativePath == "." ||
                   (!Path.IsPathRooted(relativePath) &&
                    relativePath != ".." &&
                    !relativePath.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal));
        }

        /// <summary>
        /// Returns <paramref name="path"/> with every symbolic link in it resolved.
        /// </summary>
        internal static string GetRealPath(string path)
        {
            var parent = Path.GetDirectoryName(path);
            if (parent is null)
            {
                return path;
            }

            var current = Path.Combine(GetRealPath(parent), Path.GetFileName(path));
            var linkTarget = Path.Exists(current) ? new DirectoryInfo(current).ResolveLinkTarget(returnFinalTarget: true) : null;
            return linkTarget is null ? current : GetRealPath(linkTarget.FullName);
        }

        private static string GetTempPath(string target)
        {
            var directory = Path.GetDirectoryName(target) ?? string.Empty;
            return Path.Combine(directory, $".{Path.GetFileName(target)}.{Guid.NewGuid():N}.tmp");
        }

        private static void DeleteQuietly(string path)
        {
            // Best-effort cleanup while another exception is already on its way to the caller;
            // a failure here must not hide that original exception.
            try
            {
                if (Directory.Exists(path))
                {
                    Directory.Delete(path, recursive: true);
                }
                else
                {
                    File.Delete(path);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
    }
}
