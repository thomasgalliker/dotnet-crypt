using System.Buffers;
using System.Security.Cryptography;

namespace Crypt.Internals
{
    /// <summary>
    /// A stream that encrypts everything written to it, or decrypts and authenticates everything read from it,
    /// chunk by chunk. Like <see cref="CryptoStream"/>, one instance works in one direction only.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Encrypt mode (write-only): call <see cref="FinishAsync"/> after the last write. Disposing without finishing
    /// does NOT write the final chunk, so an aborted encryption can never produce data that decrypts successfully.
    /// </para>
    /// <para>
    /// Decrypt mode (read-only): only authenticated plaintext is returned, and the end of the stream is reported
    /// only after the final chunk was verified. Read it to the end to be sure nothing was cut off.
    /// </para>
    /// The inner stream is never disposed.
    /// </remarks>
    internal sealed class CipherStream : Stream
    {
        private readonly Stream inner;
        private readonly ChunkCipher cipher;
        private readonly CipherStreamMode mode;
        private readonly int chunkSize;
        private readonly int recordCapacity;
        private readonly byte[] plaintextBuffer;
        private readonly byte[] recordBuffer;
        private int plaintextOffset;
        private int plaintextLength;
        private bool hasPeekedByte;
        private bool completed;
        private bool disposed;

        private CipherStream(Stream inner, ChunkCipher cipher, CipherStreamMode mode, CipherHeader header)
        {
            this.inner = inner;
            this.cipher = cipher;
            this.mode = mode;
            this.ContentKind = header.ContentKind;
            this.chunkSize = header.ChunkSize;
            this.recordCapacity = header.ChunkSize + FormatConstants.TagSize;
            this.plaintextBuffer = ArrayPool<byte>.Shared.Rent(this.chunkSize);

            // In decrypt mode, one extra byte holds the byte peeked after a full record to find out whether more chunks follow.
            this.recordBuffer = ArrayPool<byte>.Shared.Rent(this.recordCapacity + 1);
        }

        /// <summary>
        /// What the encrypted payload contains.
        /// </summary>
        internal ContentKind ContentKind { get; }

        /// <summary>
        /// Derives the key, writes the header to <paramref name="inner"/> and returns a stream that encrypts into it.
        /// </summary>
        internal static async Task<CipherStream> CreateEncryptorAsync(
            Stream inner,
            string password,
            ContentKind contentKind,
            CipherAlgorithm cipher,
            int iterations,
            int chunkSize,
            CancellationToken cancellationToken)
        {
            var header = CipherHeader.Create(contentKind, cipher, iterations, chunkSize);
            var (encryptionKey, passwordCheck) = KeyDerivation.Derive(password, header.Salt, iterations, FormatConstants.GetKeySize(cipher));
            header = header.WithPasswordCheck(passwordCheck);
            var headerBytes = header.ToBytes();

            var chunkCipher = CreateChunkCipher(header, encryptionKey, headerBytes);
            var stream = new CipherStream(inner, chunkCipher, CipherStreamMode.Encrypt, header);
            try
            {
                await inner.WriteAsync(headerBytes, cancellationToken).ConfigureAwait(false);
                return stream;
            }
            catch
            {
                await stream.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        /// <summary>
        /// Reads the header from <paramref name="inner"/>, derives the key, checks the password
        /// and returns a stream that decrypts from it.
        /// </summary>
        /// <exception cref="InvalidEncryptedDataException">The input is not data encrypted by dotnet-crypt.</exception>
        /// <exception cref="InvalidPasswordException">The password is wrong.</exception>
        internal static async Task<CipherStream> CreateDecryptorAsync(Stream inner, string password, CancellationToken cancellationToken)
        {
            var (header, headerBytes) = await CipherHeader.ReadAsync(inner, cancellationToken).ConfigureAwait(false);
            var (encryptionKey, passwordCheck) = KeyDerivation.Derive(password, header.Salt, header.Iterations, FormatConstants.GetKeySize(header.Cipher));

            if (!CryptographicOperations.FixedTimeEquals(passwordCheck, header.PasswordCheck))
            {
                CryptographicOperations.ZeroMemory(encryptionKey);
                throw new InvalidPasswordException();
            }

            var chunkCipher = CreateChunkCipher(header, encryptionKey, headerBytes);
            return new CipherStream(inner, chunkCipher, CipherStreamMode.Decrypt, header);
        }

        private static ChunkCipher CreateChunkCipher(CipherHeader header, byte[] encryptionKey, byte[] headerBytes)
        {
            try
            {
                return new ChunkCipher(header.Cipher, encryptionKey, header.NoncePrefix, headerBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encryptionKey);
            }
        }

        public override bool CanRead => this.mode == CipherStreamMode.Decrypt && !this.disposed;

        public override bool CanSeek => false;

        public override bool CanWrite => this.mode == CipherStreamMode.Encrypt && !this.completed && !this.disposed;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        // ---- Encrypt mode ----

        public override void Write(byte[] buffer, int offset, int count)
        {
            this.WriteCoreAsync(buffer.AsMemory(offset, count), useAsync: false, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            return this.WriteCoreAsync(buffer.AsMemory(offset, count), useAsync: true, cancellationToken).AsTask();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            return this.WriteCoreAsync(buffer, useAsync: true, cancellationToken);
        }

        /// <summary>
        /// Encrypts the buffered data as the final chunk. No more data can be written afterwards.
        /// </summary>
        internal async Task FinishAsync(CancellationToken cancellationToken)
        {
            this.ThrowIfNotWritable();
            await this.WriteChunkAsync(isLast: true, useAsync: true, cancellationToken).ConfigureAwait(false);
            this.completed = true;
            await this.inner.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        private async ValueTask WriteCoreAsync(ReadOnlyMemory<byte> buffer, bool useAsync, CancellationToken cancellationToken)
        {
            this.ThrowIfNotWritable();

            while (!buffer.IsEmpty)
            {
                // A full buffer is only written once more data arrives, because the final chunk
                // has to be marked as such and we cannot know in advance which one it is.
                if (this.plaintextLength == this.chunkSize)
                {
                    await this.WriteChunkAsync(isLast: false, useAsync, cancellationToken).ConfigureAwait(false);
                }

                var count = Math.Min(buffer.Length, this.chunkSize - this.plaintextLength);
                buffer.Span[..count].CopyTo(this.plaintextBuffer.AsSpan(this.plaintextLength));
                this.plaintextLength += count;
                buffer = buffer[count..];
            }
        }

        private async ValueTask WriteChunkAsync(bool isLast, bool useAsync, CancellationToken cancellationToken)
        {
            var recordLength = this.plaintextLength + FormatConstants.TagSize;
            this.cipher.Encrypt(this.plaintextBuffer.AsSpan(0, this.plaintextLength), this.recordBuffer.AsSpan(0, recordLength), isLast);
            this.plaintextLength = 0;

            if (useAsync)
            {
                await this.inner.WriteAsync(this.recordBuffer.AsMemory(0, recordLength), cancellationToken).ConfigureAwait(false);
            }
            else
            {
                this.inner.Write(this.recordBuffer, 0, recordLength);
            }
        }

        private void ThrowIfNotWritable()
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            if (this.mode != CipherStreamMode.Encrypt)
            {
                throw new NotSupportedException("A decrypting CipherStream cannot be written to.");
            }

            if (this.completed)
            {
                throw new InvalidOperationException("The CipherStream is already finished.");
            }
        }

        // ---- Decrypt mode ----

        public override int Read(byte[] buffer, int offset, int count)
        {
            return this.ReadCoreAsync(buffer.AsMemory(offset, count), useAsync: false, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            return this.ReadCoreAsync(buffer.AsMemory(offset, count), useAsync: true, cancellationToken).AsTask();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            return this.ReadCoreAsync(buffer, useAsync: true, cancellationToken);
        }

        private async ValueTask<int> ReadCoreAsync(Memory<byte> buffer, bool useAsync, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            if (this.mode != CipherStreamMode.Decrypt)
            {
                throw new NotSupportedException("An encrypting CipherStream cannot be read from.");
            }

            while (this.plaintextOffset == this.plaintextLength)
            {
                if (this.completed || buffer.IsEmpty)
                {
                    return 0;
                }

                await this.ReadChunkAsync(useAsync, cancellationToken).ConfigureAwait(false);
            }

            var count = Math.Min(buffer.Length, this.plaintextLength - this.plaintextOffset);
            this.plaintextBuffer.AsSpan(this.plaintextOffset, count).CopyTo(buffer.Span);
            this.plaintextOffset += count;
            return count;
        }

        private async ValueTask ReadChunkAsync(bool useAsync, CancellationToken cancellationToken)
        {
            var length = 0;
            if (this.hasPeekedByte)
            {
                this.recordBuffer[0] = this.recordBuffer[this.recordCapacity];
                this.hasPeekedByte = false;
                length = 1;
            }

            length += await this.ReadInnerAsync(this.recordBuffer.AsMemory(length, this.recordCapacity - length), useAsync, cancellationToken).ConfigureAwait(false);

            // A short record is the last one. After a full record, peek one byte to see whether another follows.
            var isLast = length < this.recordCapacity ||
                         await this.ReadInnerAsync(this.recordBuffer.AsMemory(this.recordCapacity, 1), useAsync, cancellationToken).ConfigureAwait(false) == 0;
            this.hasPeekedByte = !isLast;

            if (length < FormatConstants.TagSize)
            {
                throw new InvalidEncryptedDataException("The encrypted data is truncated.");
            }

            if (!this.cipher.TryDecrypt(this.recordBuffer.AsSpan(0, length), this.plaintextBuffer, isLast))
            {
                throw new InvalidEncryptedDataException("The encrypted data was modified, truncated or reordered.");
            }

            this.plaintextOffset = 0;
            this.plaintextLength = length - FormatConstants.TagSize;
            this.completed = isLast;
        }

        private async ValueTask<int> ReadInnerAsync(Memory<byte> buffer, bool useAsync, CancellationToken cancellationToken)
        {
            return useAsync
                ? await this.inner.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false)
                : this.inner.ReadAtLeast(buffer.Span, buffer.Length, throwOnEndOfStream: false);
        }

        // ---- Common ----

        public override void Flush()
        {
            // Data is only written in whole chunks; a partial chunk stays buffered until more data arrives or FinishAsync is called.
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && !this.disposed)
            {
                this.disposed = true;
                this.cipher.Dispose();
                ArrayPool<byte>.Shared.Return(this.plaintextBuffer, clearArray: true);
                ArrayPool<byte>.Shared.Return(this.recordBuffer);
            }

            base.Dispose(disposing);
        }
    }
}
