using System.Buffers.Binary;
using Crypt.Internals;

namespace Crypt.Tests
{
    public partial class CryptoHelperTests
    {
        private const int ChunkSize = FormatConstants.DefaultChunkSize;
        private const int RecordSize = ChunkSize + FormatConstants.TagSize;

        public static TheoryData<CipherAlgorithm, int> CiphersAndLengths()
        {
            var data = new TheoryData<CipherAlgorithm, int>();
            foreach (var cipher in Enum.GetValues<CipherAlgorithm>())
            {
                foreach (var length in new[] { 0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, (3 * ChunkSize) + 7 })
                {
                    data.Add(cipher, length);
                }
            }

            return data;
        }

        public static TheoryData<CipherAlgorithm> Ciphers => TestData.Ciphers;

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [MemberData(nameof(CiphersAndLengths))]
        public async Task EncryptStreamAsync_DecryptStreamAsync_RoundTrip_ReturnsOriginalData(CipherAlgorithm cipher, int length)
        {
            // Arrange
            var plaintext = TestData.RandomBytes(length);

            // Act
            var encrypted = await EncryptAsync(plaintext, cipher);
            var decrypted = await DecryptAsync(encrypted);

            // Assert
            decrypted.Should().Equal(plaintext);
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [MemberData(nameof(Ciphers))]
        public async Task EncryptStreamAsync_Cipher_StoresCipherInHeader(CipherAlgorithm cipher)
        {
            // Act
            var encrypted = await EncryptAsync(TestData.RandomBytes(10), cipher);

            // Assert
            CipherHeader.Parse(encrypted).Cipher.Should().Be(cipher);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task EncryptStreamAsync_DefaultOptions_UsesAes256GcmAndDefaultIterations()
        {
            // Arrange
            var output = new MemoryStream();

            // Act
            await CryptoHelper.EncryptStreamAsync(new MemoryStream([1, 2, 3]), output, TestData.Password);

            // Assert
            var header = CipherHeader.Parse(output.ToArray());
            header.Cipher.Should().Be(CipherAlgorithm.Aes256Gcm);
            header.Iterations.Should().Be(EncryptionOptions.DefaultIterations);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task EncryptStreamAsync_SameInputTwice_ProducesDifferentOutput()
        {
            // Arrange
            var plaintext = TestData.RandomBytes(100);

            // Act
            var encrypted1 = await EncryptAsync(plaintext);
            var encrypted2 = await EncryptAsync(plaintext);

            // Assert
            encrypted1.Should().NotEqual(encrypted2);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task EncryptStreamAsync_Output_DoesNotContainPlaintext()
        {
            // Arrange
            var plaintext = "very secret text, very secret text, very secret text"u8.ToArray();

            // Act
            var encrypted = await EncryptAsync(plaintext);

            // Assert
            encrypted.AsSpan().IndexOf("secret"u8).Should().Be(-1);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task EncryptStreamAsync_EmptyPassword_ThrowsArgumentException()
        {
            // Act
            var action = () => CryptoHelper.EncryptStreamAsync(new MemoryStream(), new MemoryStream(), string.Empty);

            // Assert
            await action.Should().ThrowAsync<ArgumentException>();
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(EncryptionOptions.MinIterations - 1)]
        [InlineData(EncryptionOptions.MaxIterations + 1)]
        public async Task EncryptStreamAsync_IterationsOutOfRange_ThrowsArgumentOutOfRangeException(int iterations)
        {
            // Arrange
            var options = new EncryptionOptions { Iterations = iterations };

            // Act
            var action = () => CryptoHelper.EncryptStreamAsync(new MemoryStream(), new MemoryStream(), TestData.Password, options);

            // Assert
            await action.Should().ThrowAsync<ArgumentOutOfRangeException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task EncryptStreamAsync_UnknownCipher_ThrowsArgumentOutOfRangeException()
        {
            // Arrange
            var options = TestData.FastOptions with { Cipher = (CipherAlgorithm)99 };

            // Act
            var action = () => CryptoHelper.EncryptStreamAsync(new MemoryStream(), new MemoryStream(), TestData.Password, options);

            // Assert
            await action.Should().ThrowAsync<ArgumentOutOfRangeException>();
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [MemberData(nameof(Ciphers))]
        public async Task DecryptStreamAsync_WrongPassword_ThrowsInvalidPasswordException(CipherAlgorithm cipher)
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes(100), cipher);

            // Act
            var action = () => DecryptAsync(encrypted, TestData.WrongPassword);

            // Assert
            await action.Should().ThrowAsync<InvalidPasswordException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task DecryptStreamAsync_ModifiedSalt_ThrowsInvalidPasswordException()
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes(100));
            encrypted[CipherHeader.SaltOffset] ^= 0x01;

            // Act
            var action = () => DecryptAsync(encrypted);

            // Assert
            await action.Should().ThrowAsync<InvalidPasswordException>();
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(CipherHeader.NoncePrefixOffset, 0x01)]
        [InlineData(CipherHeader.ChunkSizeOffset, 0x01)]
        [InlineData(CipherHeader.CipherOffset, (byte)CipherAlgorithm.Aes256Gcm ^ (byte)CipherAlgorithm.ChaCha20Poly1305)]
        public async Task DecryptStreamAsync_ModifiedHeaderField_ThrowsInvalidEncryptedDataException(int offset, byte mask)
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes(100));
            encrypted[offset] ^= mask;

            // Act
            var action = () => DecryptAsync(encrypted);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(CipherHeader.Size)]
        [InlineData(CipherHeader.Size + 50)]
        [InlineData(CipherHeader.Size + RecordSize - 1)]
        [InlineData(CipherHeader.Size + RecordSize + 5)]
        public async Task DecryptStreamAsync_ModifiedCiphertextOrTag_ThrowsInvalidEncryptedDataException(int position)
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes((2 * ChunkSize) + 100));
            encrypted[position] ^= 0x01;

            // Act
            var action = () => DecryptAsync(encrypted);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task DecryptStreamAsync_TruncatedAtChunkBoundary_ThrowsInvalidEncryptedDataException()
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes((2 * ChunkSize) + 100));
            var truncated = encrypted[..(CipherHeader.Size + (2 * RecordSize))];

            // Act
            var action = () => DecryptAsync(truncated);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task DecryptStreamAsync_TruncatedInsideChunk_ThrowsInvalidEncryptedDataException()
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes((2 * ChunkSize) + 100));
            var truncated = encrypted[..^10];

            // Act
            var action = () => DecryptAsync(truncated);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task DecryptStreamAsync_LastChunkRemoved_ThrowsInvalidEncryptedDataException()
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes(2 * ChunkSize));
            var withoutLastChunk = encrypted[..(CipherHeader.Size + RecordSize)];

            // Act
            var action = () => DecryptAsync(withoutLastChunk);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task DecryptStreamAsync_SwappedChunks_ThrowsInvalidEncryptedDataException()
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes((2 * ChunkSize) + 100));
            var firstChunk = encrypted.AsSpan(CipherHeader.Size, RecordSize).ToArray();
            encrypted.AsSpan(CipherHeader.Size + RecordSize, RecordSize).CopyTo(encrypted.AsSpan(CipherHeader.Size));
            firstChunk.CopyTo(encrypted.AsSpan(CipherHeader.Size + RecordSize));

            // Act
            var action = () => DecryptAsync(encrypted);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task DecryptStreamAsync_TrailingBytes_ThrowsInvalidEncryptedDataException()
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes(100));
            byte[] extended = [.. encrypted, 0x00];

            // Act
            var action = () => DecryptAsync(extended);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task DecryptStreamAsync_HeaderOnly_ThrowsInvalidEncryptedDataException()
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes(100));
            var headerOnly = encrypted[..CipherHeader.Size];

            // Act
            var action = () => DecryptAsync(headerOnly);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(0)]
        [InlineData(10)]
        [InlineData(500)]
        public async Task DecryptStreamAsync_NotEncrypted_ThrowsInvalidEncryptedDataException(int length)
        {
            // Arrange
            var plaintext = TestData.RandomBytes(length);

            // Act
            var action = () => DecryptAsync(plaintext);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task DecryptStreamAsync_IterationsAboveLimit_ThrowsInvalidEncryptedDataException()
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes(100));
            BinaryPrimitives.WriteInt32LittleEndian(encrypted.AsSpan(CipherHeader.IterationsOffset), int.MaxValue);

            // Act
            var action = () => DecryptAsync(encrypted);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task DecryptStreamAsync_DamagedLastChunk_WritesOnlyAuthenticatedChunks()
        {
            // Arrange
            var plaintext = TestData.RandomBytes((2 * ChunkSize) + 100);
            var encrypted = await EncryptAsync(plaintext);
            encrypted[^1] ^= 0x01;
            var output = new MemoryStream();

            // Act
            var action = () => CryptoHelper.DecryptStreamAsync(new MemoryStream(encrypted), output, TestData.Password);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
            output.ToArray().Should().Equal(plaintext[..(2 * ChunkSize)]);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void GetDefaultEncryptedPath_Path_AppendsExtension()
        {
            // Arrange
            var path = Path.Combine(Path.GetTempPath(), "secrets.json");

            // Act
            var encryptedPath = CryptoHelper.GetDefaultEncryptedPath(path);

            // Assert
            encryptedPath.Should().Be(path + ".encrypted");
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void GetDefaultEncryptedPath_FolderWithTrailingSeparator_AppendsExtensionToFolderName()
        {
            // Arrange
            var path = Path.Combine(Path.GetTempPath(), "folder");

            // Act
            var encryptedPath = CryptoHelper.GetDefaultEncryptedPath(path + Path.DirectorySeparatorChar);

            // Assert
            encryptedPath.Should().Be(path + ".encrypted");
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData("secrets.json.encrypted", true, "secrets.json")]
        [InlineData("folder.ENCRYPTED", true, "folder")]
        [InlineData("secrets.json", false, "")]
        [InlineData(".encrypted", false, "")]
        public void TryGetDefaultDecryptedPath_FileName_ReturnsExpectedResult(string fileName, bool expectedResult, string expectedFileName)
        {
            // Arrange
            var directory = Path.GetTempPath();

            // Act
            var result = CryptoHelper.TryGetDefaultDecryptedPath(Path.Combine(directory, fileName), out var decryptedPath);

            // Assert
            result.Should().Be(expectedResult);
            decryptedPath.Should().Be(expectedResult ? Path.GetFullPath(Path.Combine(directory, expectedFileName)) : string.Empty);
        }

        private static async Task<byte[]> EncryptAsync(byte[] plaintext, CipherAlgorithm cipher = CipherAlgorithm.Aes256Gcm)
        {
            var output = new MemoryStream();
            var options = TestData.FastOptions with { Cipher = cipher };
            await CryptoHelper.EncryptStreamAsync(new MemoryStream(plaintext), output, TestData.Password, options);
            return output.ToArray();
        }

        private static async Task<byte[]> DecryptAsync(byte[] encrypted, string password = TestData.Password)
        {
            var output = new MemoryStream();
            await CryptoHelper.DecryptStreamAsync(new MemoryStream(encrypted), output, password);
            return output.ToArray();
        }
    }
}
