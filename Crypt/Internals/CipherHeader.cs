using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Crypt.Internals
{
    /// <summary>
    /// The fixed-size header at the start of all encrypted data.
    /// </summary>
    /// <remarks>
    /// Layout (little-endian):
    /// magic(4) | version(1) | content kind(1) | kdf(1) | cipher(1) | iterations(4) | salt(16) |
    /// chunk size(4) | nonce prefix(7) | password check(16).
    /// The serialized header is the associated data of every chunk, so no byte of it can be changed unnoticed.
    /// </remarks>
    internal sealed class CipherHeader
    {
        internal const int VersionOffset = 4;
        internal const int KindOffset = 5;
        internal const int KdfOffset = 6;
        internal const int CipherOffset = 7;
        internal const int IterationsOffset = 8;
        internal const int SaltOffset = IterationsOffset + sizeof(int);
        internal const int ChunkSizeOffset = SaltOffset + FormatConstants.SaltSize;
        internal const int NoncePrefixOffset = ChunkSizeOffset + sizeof(int);
        internal const int PasswordCheckOffset = NoncePrefixOffset + FormatConstants.NoncePrefixSize;

        /// <summary>
        /// The size of the serialized header in bytes.
        /// </summary>
        internal const int Size = PasswordCheckOffset + FormatConstants.PasswordCheckSize;

        private CipherHeader(
            ContentKind contentKind, CipherAlgorithm cipher, int iterations, byte[] salt, int chunkSize, byte[] noncePrefix, byte[] passwordCheck)
        {
            this.ContentKind = contentKind;
            this.Cipher = cipher;
            this.Iterations = iterations;
            this.Salt = salt;
            this.ChunkSize = chunkSize;
            this.NoncePrefix = noncePrefix;
            this.PasswordCheck = passwordCheck;
        }

        internal ContentKind ContentKind { get; }

        internal CipherAlgorithm Cipher { get; }

        internal int Iterations { get; }

        internal byte[] Salt { get; }

        internal int ChunkSize { get; }

        internal byte[] NoncePrefix { get; }

        internal byte[] PasswordCheck { get; }

        /// <summary>
        /// Creates a header with a fresh random salt and nonce prefix and an empty password check.
        /// Set the password check with <see cref="WithPasswordCheck"/> once the keys are derived from the salt.
        /// </summary>
        internal static CipherHeader Create(ContentKind contentKind, CipherAlgorithm cipher, int iterations, int chunkSize)
        {
            return new CipherHeader(
                contentKind,
                cipher,
                iterations,
                RandomNumberGenerator.GetBytes(FormatConstants.SaltSize),
                chunkSize,
                RandomNumberGenerator.GetBytes(FormatConstants.NoncePrefixSize),
                new byte[FormatConstants.PasswordCheckSize]);
        }

        /// <summary>
        /// Returns a copy of this header with the given password check.
        /// </summary>
        internal CipherHeader WithPasswordCheck(byte[] passwordCheck)
        {
            return new CipherHeader(this.ContentKind, this.Cipher, this.Iterations, this.Salt, this.ChunkSize, this.NoncePrefix, passwordCheck);
        }

        /// <summary>
        /// Serializes the header.
        /// </summary>
        internal byte[] ToBytes()
        {
            var bytes = new byte[Size];
            FormatConstants.Magic.CopyTo(bytes);
            bytes[VersionOffset] = FormatConstants.FormatVersion;
            bytes[KindOffset] = (byte)this.ContentKind;
            bytes[KdfOffset] = FormatConstants.KdfPbkdf2Sha256;
            bytes[CipherOffset] = (byte)this.Cipher;
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(IterationsOffset), this.Iterations);
            this.Salt.CopyTo(bytes.AsSpan(SaltOffset));
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(ChunkSizeOffset), this.ChunkSize);
            this.NoncePrefix.CopyTo(bytes.AsSpan(NoncePrefixOffset));
            this.PasswordCheck.CopyTo(bytes.AsSpan(PasswordCheckOffset));
            return bytes;
        }

        /// <summary>
        /// Parses and validates a serialized header.
        /// </summary>
        /// <exception cref="InvalidEncryptedDataException">The bytes are not a valid header.</exception>
        internal static CipherHeader Parse(ReadOnlySpan<byte> bytes)
        {
            if (bytes.Length < Size || !bytes[..FormatConstants.Magic.Length].SequenceEqual(FormatConstants.Magic))
            {
                throw new InvalidEncryptedDataException("The input is not encrypted with dotnet-crypt.");
            }

            var version = bytes[VersionOffset];
            if (version != FormatConstants.FormatVersion)
            {
                throw new InvalidEncryptedDataException($"Unsupported file format version {version}. Please update dotnet-crypt.");
            }

            var contentKind = (ContentKind)bytes[KindOffset];
            if (!Enum.IsDefined(contentKind))
            {
                throw new InvalidEncryptedDataException($"Unknown content kind {(byte)contentKind}.");
            }

            if (bytes[KdfOffset] != FormatConstants.KdfPbkdf2Sha256)
            {
                throw new InvalidEncryptedDataException($"Unsupported key derivation {bytes[KdfOffset]}.");
            }

            var cipher = (CipherAlgorithm)bytes[CipherOffset];
            if (!Enum.IsDefined(cipher))
            {
                throw new InvalidEncryptedDataException($"Unsupported cipher {(byte)cipher}. Please update dotnet-crypt.");
            }

            var iterations = BinaryPrimitives.ReadInt32LittleEndian(bytes[IterationsOffset..]);
            if (iterations is < EncryptionOptions.MinIterations or > EncryptionOptions.MaxIterations)
            {
                throw new InvalidEncryptedDataException($"The iteration count {iterations} is out of the allowed range.");
            }

            var chunkSize = BinaryPrimitives.ReadInt32LittleEndian(bytes[ChunkSizeOffset..]);
            if (chunkSize is <= 0 or > FormatConstants.MaxChunkSize)
            {
                throw new InvalidEncryptedDataException($"The chunk size {chunkSize} is out of the allowed range.");
            }

            return new CipherHeader(
                contentKind,
                cipher,
                iterations,
                bytes.Slice(SaltOffset, FormatConstants.SaltSize).ToArray(),
                chunkSize,
                bytes.Slice(NoncePrefixOffset, FormatConstants.NoncePrefixSize).ToArray(),
                bytes.Slice(PasswordCheckOffset, FormatConstants.PasswordCheckSize).ToArray());
        }

        /// <summary>
        /// Reads and parses the header from the start of <paramref name="stream"/>.
        /// </summary>
        /// <returns>The parsed header and its raw bytes (used as associated data).</returns>
        internal static async Task<(CipherHeader Header, byte[] Bytes)> ReadAsync(Stream stream, CancellationToken cancellationToken)
        {
            var bytes = new byte[Size];
            var read = await stream.ReadAtLeastAsync(bytes, Size, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
            if (read < Size)
            {
                throw new InvalidEncryptedDataException("The input is not encrypted with dotnet-crypt.");
            }

            return (Parse(bytes), bytes);
        }
    }
}
