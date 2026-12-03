using Crypt.Internals;

namespace Crypt.Tests.Internals
{
    public class KeyDerivationTests
    {
        private const int KeySize = 32;

        private static readonly byte[] Salt = TestData.RandomBytes(FormatConstants.SaltSize);

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void Derive_SameInput_ReturnsSameKeys()
        {
            // Act
            var result1 = KeyDerivation.Derive(TestData.Password, Salt, EncryptionOptions.MinIterations, KeySize);
            var result2 = KeyDerivation.Derive(TestData.Password, Salt, EncryptionOptions.MinIterations, KeySize);

            // Assert
            result1.EncryptionKey.Should().Equal(result2.EncryptionKey);
            result1.PasswordCheck.Should().Equal(result2.PasswordCheck);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void Derive_DifferentPassword_ReturnsDifferentKeys()
        {
            // Act
            var result1 = KeyDerivation.Derive(TestData.Password, Salt, EncryptionOptions.MinIterations, KeySize);
            var result2 = KeyDerivation.Derive(TestData.WrongPassword, Salt, EncryptionOptions.MinIterations, KeySize);

            // Assert
            result1.EncryptionKey.Should().NotEqual(result2.EncryptionKey);
            result1.PasswordCheck.Should().NotEqual(result2.PasswordCheck);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void Derive_DifferentSalt_ReturnsDifferentKeys()
        {
            // Arrange
            var otherSalt = TestData.RandomBytes(FormatConstants.SaltSize, seed: 99);

            // Act
            var result1 = KeyDerivation.Derive(TestData.Password, Salt, EncryptionOptions.MinIterations, KeySize);
            var result2 = KeyDerivation.Derive(TestData.Password, otherSalt, EncryptionOptions.MinIterations, KeySize);

            // Assert
            result1.EncryptionKey.Should().NotEqual(result2.EncryptionKey);
            result1.PasswordCheck.Should().NotEqual(result2.PasswordCheck);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void Derive_DifferentIterations_ReturnsDifferentKeys()
        {
            // Act
            var result1 = KeyDerivation.Derive(TestData.Password, Salt, EncryptionOptions.MinIterations, KeySize);
            var result2 = KeyDerivation.Derive(TestData.Password, Salt, EncryptionOptions.MinIterations + 1, KeySize);

            // Assert
            result1.EncryptionKey.Should().NotEqual(result2.EncryptionKey);
        }

        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData(CipherAlgorithm.Aes128Gcm, 16)]
        [InlineData(CipherAlgorithm.Aes192Gcm, 24)]
        [InlineData(CipherAlgorithm.Aes256Gcm, 32)]
        [InlineData(CipherAlgorithm.ChaCha20Poly1305, 32)]
        public void Derive_CipherKeySize_ReturnsKeyOfThatSize(CipherAlgorithm cipher, int expectedKeySize)
        {
            // Act
            var result = KeyDerivation.Derive(TestData.Password, Salt, EncryptionOptions.MinIterations, FormatConstants.GetKeySize(cipher));

            // Assert
            result.EncryptionKey.Should().HaveCount(expectedKeySize);
            result.PasswordCheck.Should().HaveCount(FormatConstants.PasswordCheckSize);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void Derive_PasswordCheck_IsIndependentOfEncryptionKey()
        {
            // Act
            var result = KeyDerivation.Derive(TestData.Password, Salt, EncryptionOptions.MinIterations, KeySize);

            // Assert
            result.EncryptionKey.AsSpan().IndexOf(result.PasswordCheck).Should().Be(-1);
        }
    }
}
