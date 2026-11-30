using Crypt.Internals;

namespace Crypt.Tests.Internals
{
    public class ChunkCipherTests
    {
        private static readonly byte[] AssociatedData = "header"u8.ToArray();

        public static TheoryData<CipherAlgorithm> Ciphers => TestData.Ciphers;

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [MemberData(nameof(Ciphers))]
        public void TryDecrypt_ChunksInOrder_ReturnsPlaintext(CipherAlgorithm cipher)
        {
            // Arrange
            var (key, noncePrefix) = CreateKeyAndNoncePrefix(cipher);
            byte[][] plaintexts = [TestData.RandomBytes(32, seed: 1), TestData.RandomBytes(32, seed: 2), TestData.RandomBytes(5, seed: 3)];
            var records = Encrypt(cipher, key, noncePrefix, plaintexts);
            using var decryptor = new ChunkCipher(cipher, key, noncePrefix, AssociatedData);

            // Act
            var decrypted = records.Select((record, index) =>
            {
                var plaintext = new byte[record.Length - FormatConstants.TagSize];
                decryptor.TryDecrypt(record, plaintext, isLast: index == records.Length - 1).Should().BeTrue();
                return plaintext;
            }).ToArray();

            // Assert
            decrypted.Should().BeEquivalentTo(plaintexts, o => o.WithStrictOrdering());
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [MemberData(nameof(Ciphers))]
        public void Encrypt_SamePlaintextTwice_ProducesDifferentRecords(CipherAlgorithm cipher)
        {
            // Arrange
            var (key, noncePrefix) = CreateKeyAndNoncePrefix(cipher);
            var plaintext = TestData.RandomBytes(32);

            // Act
            var records = Encrypt(cipher, key, noncePrefix, [plaintext, plaintext]);

            // Assert
            records[0].Should().NotEqual(records[1]);
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(true)]
        [InlineData(false)]
        public void TryDecrypt_WrongLastFlag_ReturnsFalse(bool encryptedAsLast)
        {
            // Arrange
            var (key, noncePrefix) = CreateKeyAndNoncePrefix(CipherAlgorithm.Aes256Gcm);
            using var encryptor = new ChunkCipher(CipherAlgorithm.Aes256Gcm, key, noncePrefix, AssociatedData);
            var record = new byte[10 + FormatConstants.TagSize];
            encryptor.Encrypt(TestData.RandomBytes(10), record, encryptedAsLast);
            using var decryptor = new ChunkCipher(CipherAlgorithm.Aes256Gcm, key, noncePrefix, AssociatedData);

            // Act
            var result = decryptor.TryDecrypt(record, new byte[10], isLast: !encryptedAsLast);

            // Assert
            result.Should().BeFalse();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void TryDecrypt_SecondChunkFirst_ReturnsFalse()
        {
            // Arrange
            var (key, noncePrefix) = CreateKeyAndNoncePrefix(CipherAlgorithm.Aes256Gcm);
            var records = Encrypt(CipherAlgorithm.Aes256Gcm, key, noncePrefix, [TestData.RandomBytes(16), TestData.RandomBytes(16)]);
            using var decryptor = new ChunkCipher(CipherAlgorithm.Aes256Gcm, key, noncePrefix, AssociatedData);

            // Act
            var result = decryptor.TryDecrypt(records[1], new byte[16], isLast: false);

            // Assert
            result.Should().BeFalse();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void TryDecrypt_DifferentAssociatedData_ReturnsFalse()
        {
            // Arrange
            var (key, noncePrefix) = CreateKeyAndNoncePrefix(CipherAlgorithm.Aes256Gcm);
            var records = Encrypt(CipherAlgorithm.Aes256Gcm, key, noncePrefix, [TestData.RandomBytes(16)]);
            using var decryptor = new ChunkCipher(CipherAlgorithm.Aes256Gcm, key, noncePrefix, "other header"u8.ToArray());

            // Act
            var result = decryptor.TryDecrypt(records[0], new byte[16], isLast: true);

            // Assert
            result.Should().BeFalse();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void TryDecrypt_DifferentCipherWithSameKeySize_ReturnsFalse()
        {
            // Arrange
            var (key, noncePrefix) = CreateKeyAndNoncePrefix(CipherAlgorithm.Aes256Gcm);
            var records = Encrypt(CipherAlgorithm.Aes256Gcm, key, noncePrefix, [TestData.RandomBytes(16)]);
            using var decryptor = new ChunkCipher(CipherAlgorithm.ChaCha20Poly1305, key, noncePrefix, AssociatedData);

            // Act
            var result = decryptor.TryDecrypt(records[0], new byte[16], isLast: true);

            // Assert
            result.Should().BeFalse();
        }

        private static (byte[] Key, byte[] NoncePrefix) CreateKeyAndNoncePrefix(CipherAlgorithm cipher)
        {
            return (TestData.RandomBytes(FormatConstants.GetKeySize(cipher), seed: 7), TestData.RandomBytes(FormatConstants.NoncePrefixSize, seed: 8));
        }

        private static byte[][] Encrypt(CipherAlgorithm cipher, byte[] key, byte[] noncePrefix, byte[][] plaintexts)
        {
            using var encryptor = new ChunkCipher(cipher, key, noncePrefix, AssociatedData);
            return plaintexts.Select((plaintext, index) =>
            {
                var record = new byte[plaintext.Length + FormatConstants.TagSize];
                encryptor.Encrypt(plaintext, record, isLast: index == plaintexts.Length - 1);
                return record;
            }).ToArray();
        }
    }
}
