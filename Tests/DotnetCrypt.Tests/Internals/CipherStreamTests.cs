using Crypt.Internals;

namespace Crypt.Tests.Internals
{
    /// <summary>
    /// Uses a tiny chunk size so that chunk boundaries are easy to hit.
    /// </summary>
    public class CipherStreamTests
    {
        private const int ChunkSize = 16;
        private const int RecordSize = ChunkSize + FormatConstants.TagSize;

        public static TheoryData<CipherAlgorithm> Ciphers => TestData.Ciphers;

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(0, 1)]
        [InlineData(1, 1)]
        [InlineData(ChunkSize, 1)]
        [InlineData(ChunkSize + 1, 2)]
        [InlineData(3 * ChunkSize, 3)]
        [InlineData((3 * ChunkSize) + 5, 4)]
        public async Task FinishAsync_AfterWrite_WritesHeaderAndExpectedChunks(int length, int expectedChunks)
        {
            // Arrange
            var output = new MemoryStream();
            await using var cipherStream = await CreateEncryptorAsync(output);
            await cipherStream.WriteAsync(TestData.RandomBytes(length));

            // Act
            await cipherStream.FinishAsync(CancellationToken.None);

            // Assert
            output.Length.Should().Be(CipherHeader.Size + length + (expectedChunks * FormatConstants.TagSize));
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(1)]
        [InlineData(7)]
        [InlineData(ChunkSize)]
        [InlineData(100)]
        public async Task WriteAsync_InPieces_DecryptsToSameData(int pieceSize)
        {
            // Arrange
            var plaintext = TestData.RandomBytes((5 * ChunkSize) + 3);
            var output = new MemoryStream();

            // Act
            await using (var cipherStream = await CreateEncryptorAsync(output))
            {
                for (var offset = 0; offset < plaintext.Length; offset += pieceSize)
                {
                    await cipherStream.WriteAsync(plaintext.AsMemory(offset, Math.Min(pieceSize, plaintext.Length - offset)));
                }

                await cipherStream.FinishAsync(CancellationToken.None);
            }

            // Assert
            (await DecryptAsync(output.ToArray())).Should().Equal(plaintext);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task Write_Synchronous_DecryptsWithSynchronousRead()
        {
            // Arrange
            var plaintext = TestData.RandomBytes((4 * ChunkSize) + 9);
            var output = new MemoryStream();
            await using (var cipherStream = await CreateEncryptorAsync(output))
            {
                cipherStream.Write(plaintext, 0, plaintext.Length);
                await cipherStream.FinishAsync(CancellationToken.None);
            }

            await using var decryptor = await CipherStream.CreateDecryptorAsync(new MemoryStream(output.ToArray()), TestData.Password, CancellationToken.None);
            var decrypted = new MemoryStream();

            // Act
            decryptor.CopyTo(decrypted);

            // Assert
            decrypted.ToArray().Should().Equal(plaintext);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task ReadAsync_OneByteAtATime_ReturnsAllData()
        {
            // Arrange
            var plaintext = TestData.RandomBytes((2 * ChunkSize) + 3);
            var encrypted = await EncryptAsync(plaintext);
            await using var decryptor = await CipherStream.CreateDecryptorAsync(new MemoryStream(encrypted), TestData.Password, CancellationToken.None);
            var decrypted = new List<byte>();
            var buffer = new byte[1];

            // Act
            while (await decryptor.ReadAsync(buffer) == 1)
            {
                decrypted.Add(buffer[0]);
            }

            // Assert
            decrypted.Should().Equal(plaintext);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task ReadAsync_AfterEnd_ReturnsZero()
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes(5));
            await using var decryptor = await CipherStream.CreateDecryptorAsync(new MemoryStream(encrypted), TestData.Password, CancellationToken.None);
            await decryptor.CopyToAsync(Stream.Null);

            // Act
            var read = await decryptor.ReadAsync(new byte[10]);

            // Assert
            read.Should().Be(0);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task DisposeAsync_WithoutFinish_ProducesDataThatFailsToDecrypt()
        {
            // Arrange
            var output = new MemoryStream();
            var cipherStream = await CreateEncryptorAsync(output);
            await cipherStream.WriteAsync(TestData.RandomBytes((2 * ChunkSize) + 5));

            // Act
            await cipherStream.DisposeAsync();

            // Assert
            output.Length.Should().Be(CipherHeader.Size + (2 * RecordSize));
            var action = () => DecryptAsync(output.ToArray());
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task WriteAsync_AfterFinish_ThrowsInvalidOperationException()
        {
            // Arrange
            await using var cipherStream = await CreateEncryptorAsync(new MemoryStream());
            await cipherStream.FinishAsync(CancellationToken.None);

            // Act
            var action = async () => await cipherStream.WriteAsync(new byte[1]);

            // Assert
            await action.Should().ThrowAsync<InvalidOperationException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task FinishAsync_Twice_ThrowsInvalidOperationException()
        {
            // Arrange
            await using var cipherStream = await CreateEncryptorAsync(new MemoryStream());
            await cipherStream.FinishAsync(CancellationToken.None);

            // Act
            var action = () => cipherStream.FinishAsync(CancellationToken.None);

            // Assert
            await action.Should().ThrowAsync<InvalidOperationException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task WriteAsync_AfterDispose_ThrowsObjectDisposedException()
        {
            // Arrange
            var cipherStream = await CreateEncryptorAsync(new MemoryStream());
            await cipherStream.DisposeAsync();

            // Act
            var action = async () => await cipherStream.WriteAsync(new byte[1]);

            // Assert
            await action.Should().ThrowAsync<ObjectDisposedException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task Encryptor_Capabilities_AreWriteOnly()
        {
            // Arrange
            await using var cipherStream = await CreateEncryptorAsync(new MemoryStream());

            // Act
            var action = async () => await cipherStream.ReadAsync(new byte[1]);

            // Assert
            cipherStream.CanWrite.Should().BeTrue();
            cipherStream.CanRead.Should().BeFalse();
            cipherStream.CanSeek.Should().BeFalse();
            await action.Should().ThrowAsync<NotSupportedException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task Decryptor_Capabilities_AreReadOnly()
        {
            // Arrange
            var encrypted = await EncryptAsync([1, 2, 3]);
            await using var cipherStream = await CipherStream.CreateDecryptorAsync(new MemoryStream(encrypted), TestData.Password, CancellationToken.None);

            // Act
            var action = async () => await cipherStream.WriteAsync(new byte[1]);

            // Assert
            cipherStream.CanRead.Should().BeTrue();
            cipherStream.CanWrite.Should().BeFalse();
            cipherStream.CanSeek.Should().BeFalse();
            await action.Should().ThrowAsync<NotSupportedException>();
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(false)]
        [InlineData(true)]
        public async Task CreateDecryptorAsync_ContentKind_IsReadFromHeader(bool isDirectory)
        {
            // Arrange
            var contentKind = isDirectory ? ContentKind.Directory : ContentKind.File;
            var output = new MemoryStream();
            await using (var encryptor = await CipherStream.CreateEncryptorAsync(
                output, TestData.Password, contentKind, CipherAlgorithm.Aes256Gcm, EncryptionOptions.MinIterations, ChunkSize, CancellationToken.None))
            {
                await encryptor.FinishAsync(CancellationToken.None);
            }

            // Act
            await using var decryptor = await CipherStream.CreateDecryptorAsync(new MemoryStream(output.ToArray()), TestData.Password, CancellationToken.None);

            // Assert
            decryptor.ContentKind.Should().Be(contentKind);
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [MemberData(nameof(Ciphers))]
        public async Task CreateDecryptorAsync_WrongPassword_ThrowsInvalidPasswordException(CipherAlgorithm cipher)
        {
            // Arrange
            var encrypted = await EncryptAsync([1, 2, 3], cipher);

            // Act
            var action = () => CipherStream.CreateDecryptorAsync(new MemoryStream(encrypted), TestData.WrongPassword, CancellationToken.None);

            // Assert
            await action.Should().ThrowAsync<InvalidPasswordException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task CreateDecryptorAsync_DoesNotReadBeyondHeader()
        {
            // Arrange
            var encrypted = await EncryptAsync(TestData.RandomBytes(3 * ChunkSize));
            var input = new MemoryStream(encrypted);

            // Act
            await using var decryptor = await CipherStream.CreateDecryptorAsync(input, TestData.Password, CancellationToken.None);

            // Assert
            input.Position.Should().Be(CipherHeader.Size);
        }

        private static Task<CipherStream> CreateEncryptorAsync(Stream output, CipherAlgorithm cipher = CipherAlgorithm.Aes256Gcm)
        {
            return CipherStream.CreateEncryptorAsync(
                output, TestData.Password, ContentKind.File, cipher, EncryptionOptions.MinIterations, ChunkSize, CancellationToken.None);
        }

        private static async Task<byte[]> EncryptAsync(byte[] plaintext, CipherAlgorithm cipher = CipherAlgorithm.Aes256Gcm)
        {
            var output = new MemoryStream();
            await using var cipherStream = await CreateEncryptorAsync(output, cipher);
            await cipherStream.WriteAsync(plaintext);
            await cipherStream.FinishAsync(CancellationToken.None);
            return output.ToArray();
        }

        private static async Task<byte[]> DecryptAsync(byte[] encrypted)
        {
            await using var cipherStream = await CipherStream.CreateDecryptorAsync(new MemoryStream(encrypted), TestData.Password, CancellationToken.None);
            var output = new MemoryStream();
            await cipherStream.CopyToAsync(output);
            return output.ToArray();
        }
    }
}
