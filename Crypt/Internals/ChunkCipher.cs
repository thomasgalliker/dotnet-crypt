using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Crypt.Internals
{
    /// <summary>
    /// Encrypts or decrypts a sequence of chunks with an AEAD cipher (STREAM construction).
    /// </summary>
    /// <remarks>
    /// Every chunk gets its own nonce: nonce prefix(7) | chunk counter(4, big-endian) | last-chunk flag(1).
    /// The counter makes reordered or dropped chunks fail authentication, the flag does the same for
    /// data that was cut off at a chunk boundary. The header is the associated data of every chunk.
    /// </remarks>
    internal sealed class ChunkCipher : IDisposable
    {
        private const int CounterOffset = FormatConstants.NoncePrefixSize;
        private const int LastFlagOffset = CounterOffset + sizeof(uint);
        private const byte LastChunkFlag = 1;

        private readonly IDisposable aead;
        private readonly byte[] noncePrefix;
        private readonly byte[] associatedData;
        private uint counter;
        private bool counterExhausted;

        internal ChunkCipher(CipherAlgorithm cipher, ReadOnlySpan<byte> key, byte[] noncePrefix, byte[] associatedData)
        {
            this.aead = CreateAead(cipher, key);
            this.noncePrefix = noncePrefix;
            this.associatedData = associatedData;
        }

        /// <summary>
        /// Encrypts the next chunk. <paramref name="record"/> receives ciphertext followed by the tag
        /// and must be exactly <c>plaintext.Length + TagSize</c> bytes long.
        /// </summary>
        internal void Encrypt(ReadOnlySpan<byte> plaintext, Span<byte> record, bool isLast)
        {
            Span<byte> nonce = stackalloc byte[FormatConstants.NonceSize];
            this.NextNonce(nonce, isLast);

            var ciphertext = record[..plaintext.Length];
            var tag = record.Slice(plaintext.Length, FormatConstants.TagSize);
            if (this.aead is AesGcm aesGcm)
            {
                aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, this.associatedData);
            }
            else
            {
                ((ChaCha20Poly1305)this.aead).Encrypt(nonce, plaintext, ciphertext, tag, this.associatedData);
            }
        }

        /// <summary>
        /// Decrypts the next chunk. <paramref name="record"/> is ciphertext followed by the tag.
        /// </summary>
        /// <returns><c>false</c> if the chunk fails authentication.</returns>
        internal bool TryDecrypt(ReadOnlySpan<byte> record, Span<byte> plaintext, bool isLast)
        {
            Span<byte> nonce = stackalloc byte[FormatConstants.NonceSize];
            this.NextNonce(nonce, isLast);

            var ciphertextLength = record.Length - FormatConstants.TagSize;
            var ciphertext = record[..ciphertextLength];
            var tag = record[ciphertextLength..];
            try
            {
                if (this.aead is AesGcm aesGcm)
                {
                    aesGcm.Decrypt(nonce, ciphertext, tag, plaintext[..ciphertextLength], this.associatedData);
                }
                else
                {
                    ((ChaCha20Poly1305)this.aead).Decrypt(nonce, ciphertext, tag, plaintext[..ciphertextLength], this.associatedData);
                }

                return true;
            }
            catch (AuthenticationTagMismatchException)
            {
                // The plaintext was cleared by the cipher; the caller reports the error.
                return false;
            }
        }

        private static IDisposable CreateAead(CipherAlgorithm cipher, ReadOnlySpan<byte> key)
        {
            if (cipher == CipherAlgorithm.ChaCha20Poly1305)
            {
                if (!ChaCha20Poly1305.IsSupported)
                {
                    throw new EncryptionException("ChaCha20-Poly1305 is not supported on this platform.");
                }

                return new ChaCha20Poly1305(key);
            }

            if (!AesGcm.IsSupported)
            {
                throw new EncryptionException("AES-GCM is not supported on this platform.");
            }

            return new AesGcm(key, FormatConstants.TagSize);
        }

        private void NextNonce(Span<byte> nonce, bool isLast)
        {
            if (this.counterExhausted)
            {
                throw new EncryptionException("The input is too large to be encrypted.");
            }

            this.noncePrefix.CopyTo(nonce);
            BinaryPrimitives.WriteUInt32BigEndian(nonce[CounterOffset..], this.counter);
            nonce[LastFlagOffset] = isLast ? LastChunkFlag : (byte)0;

            if (this.counter == uint.MaxValue)
            {
                this.counterExhausted = true;
            }
            else
            {
                this.counter++;
            }
        }

        public void Dispose()
        {
            this.aead.Dispose();
        }
    }
}
