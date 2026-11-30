using Crypt.Internals;

namespace Crypt.Tests.Internals
{
    public class CipherHeaderTests
    {
        public static TheoryData<CipherAlgorithm> Ciphers => TestData.Ciphers;

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [MemberData(nameof(Ciphers))]
        public void Parse_SerializedHeader_ReturnsSameValues(CipherAlgorithm cipher)
        {
            // Arrange
            var passwordCheck = TestData.RandomBytes(FormatConstants.PasswordCheckSize);
            var header = CipherHeader.Create(ContentKind.Directory, cipher, 123_456, 4096).WithPasswordCheck(passwordCheck);

            // Act
            var parsed = CipherHeader.Parse(header.ToBytes());

            // Assert
            parsed.ContentKind.Should().Be(ContentKind.Directory);
            parsed.Cipher.Should().Be(cipher);
            parsed.Iterations.Should().Be(123_456);
            parsed.Salt.Should().Equal(header.Salt);
            parsed.ChunkSize.Should().Be(4096);
            parsed.NoncePrefix.Should().Equal(header.NoncePrefix);
            parsed.PasswordCheck.Should().Equal(passwordCheck);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void ToBytes_Header_StartsWithMagicAndVersion()
        {
            // Arrange
            var header = CreateHeader();

            // Act
            var bytes = header.ToBytes();

            // Assert
            bytes.Should().HaveCount(CipherHeader.Size);
            bytes[..4].Should().Equal("DCRY"u8.ToArray());
            bytes[CipherHeader.VersionOffset].Should().Be(FormatConstants.FormatVersion);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void Create_TwoHeaders_HaveDifferentSaltAndNoncePrefix()
        {
            // Act
            var header1 = CreateHeader();
            var header2 = CreateHeader();

            // Assert
            header1.Salt.Should().NotEqual(header2.Salt);
            header1.NoncePrefix.Should().NotEqual(header2.NoncePrefix);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void Parse_TooShort_ThrowsInvalidEncryptedDataException()
        {
            // Arrange
            var bytes = CreateHeader().ToBytes()[..(CipherHeader.Size - 1)];

            // Act
            var action = () => CipherHeader.Parse(bytes);

            // Assert
            action.Should().Throw<InvalidEncryptedDataException>();
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(0, (byte)'X')]
        [InlineData(CipherHeader.VersionOffset, 2)]
        [InlineData(CipherHeader.KindOffset, 0)]
        [InlineData(CipherHeader.KindOffset, 3)]
        [InlineData(CipherHeader.KdfOffset, 2)]
        [InlineData(CipherHeader.CipherOffset, 0)]
        [InlineData(CipherHeader.CipherOffset, 5)]
        public void Parse_InvalidByte_ThrowsInvalidEncryptedDataException(int offset, byte value)
        {
            // Arrange
            var bytes = CreateHeader().ToBytes();
            bytes[offset] = value;

            // Act
            var action = () => CipherHeader.Parse(bytes);

            // Assert
            action.Should().Throw<InvalidEncryptedDataException>();
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(EncryptionOptions.MinIterations - 1)]
        [InlineData(EncryptionOptions.MaxIterations + 1)]
        public void Parse_IterationsOutOfRange_ThrowsInvalidEncryptedDataException(int iterations)
        {
            // Arrange
            var bytes = CipherHeader.Create(ContentKind.File, CipherAlgorithm.Aes256Gcm, iterations, FormatConstants.DefaultChunkSize).ToBytes();

            // Act
            var action = () => CipherHeader.Parse(bytes);

            // Assert
            action.Should().Throw<InvalidEncryptedDataException>();
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(0)]
        [InlineData(-1)]
        [InlineData(FormatConstants.MaxChunkSize + 1)]
        public void Parse_ChunkSizeOutOfRange_ThrowsInvalidEncryptedDataException(int chunkSize)
        {
            // Arrange
            var bytes = CipherHeader.Create(ContentKind.File, CipherAlgorithm.Aes256Gcm, EncryptionOptions.MinIterations, chunkSize).ToBytes();

            // Act
            var action = () => CipherHeader.Parse(bytes);

            // Assert
            action.Should().Throw<InvalidEncryptedDataException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public async Task ReadAsync_TooShortStream_ThrowsInvalidEncryptedDataException()
        {
            // Arrange
            var stream = new MemoryStream(CreateHeader().ToBytes()[..10]);

            // Act
            var action = () => CipherHeader.ReadAsync(stream, CancellationToken.None);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        private static CipherHeader CreateHeader()
        {
            return CipherHeader.Create(ContentKind.File, CipherAlgorithm.Aes256Gcm, EncryptionOptions.MinIterations, FormatConstants.DefaultChunkSize);
        }
    }
}
