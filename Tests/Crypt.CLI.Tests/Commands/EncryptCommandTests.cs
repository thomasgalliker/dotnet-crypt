using Crypt.CLI.Commands;
using Crypt.CLI.Passwords;

namespace Crypt.CLI.Tests.Commands
{
    /// <summary>
    /// Checks the main features of the encrypt command. The encryption itself is tested in Crypt.Tests.
    /// </summary>
    public class EncryptCommandTests
    {
        private const string Password = "correct horse battery staple";

        /// <summary>
        /// Offset of the cipher id in the file header (see the file format in README.md).
        /// </summary>
        private const int CipherHeaderOffset = 7;

        private readonly AutoMocker autoMocker;

        public EncryptCommandTests(ITestOutputHelper testOutputHelper)
        {
            this.autoMocker = new AutoMocker();
            this.autoMocker.Use<ILogger<EncryptCommand>>(new TestOutputHelperLogger<EncryptCommand>(testOutputHelper));
            this.autoMocker.Use<ILogger<PasswordResolver>>(new TestOutputHelperLogger<PasswordResolver>(testOutputHelper));
            this.autoMocker.Use(this.autoMocker.CreateInstance<PasswordResolver>());
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task InvokeAsync_File_WritesEncryptedFileAndReturnsSuccess()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.WriteFile("secrets.json", "{ \"key\": \"value\" }"u8.ToArray());
            var encryptCommand = this.autoMocker.CreateInstance<EncryptCommand>();

            // Act
            var exitCode = await encryptCommand.Parse(["-i", inputPath, "-p", Password]).InvokeAsync();

            // Assert
            exitCode.Should().Be(ExitCodes.Success);
            var decryptedPath = await CryptoHelper.DecryptFileAsync(inputPath + ".encrypted", temp.Combine("decrypted.json"), Password);
            (await File.ReadAllTextAsync(decryptedPath)).Should().Be("{ \"key\": \"value\" }");
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task InvokeAsync_PasswordFromRedirectedInput_EncryptsWithoutConfirmation()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.WriteFile("a.txt", "hello"u8.ToArray());
            var passwordReaderMock = this.autoMocker.GetMock<IPasswordReader>();
            passwordReaderMock.SetupGet(r => r.IsInteractive).Returns(false);
            passwordReaderMock.Setup(r => r.ReadPassword(It.IsAny<string>())).Returns(Password);
            var encryptCommand = this.autoMocker.CreateInstance<EncryptCommand>();

            // Act
            var exitCode = await encryptCommand.Parse(["-i", inputPath]).InvokeAsync();

            // Assert
            exitCode.Should().Be(ExitCodes.Success);
            passwordReaderMock.Verify(r => r.ReadPassword(It.IsAny<string>()), Times.Once);
            await CryptoHelper.DecryptFileAsync(inputPath + ".encrypted", temp.Combine("b.txt"), Password);
        }

        [Theory]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        [InlineData("aes128-gcm", CipherAlgorithm.Aes128Gcm)]
        [InlineData("chacha20-poly1305", CipherAlgorithm.ChaCha20Poly1305)]
        public async Task InvokeAsync_WithCipherOption_UsesCipher(string cipherName, CipherAlgorithm expectedCipher)
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.WriteFile("a.txt", "hello"u8.ToArray());
            var encryptCommand = this.autoMocker.CreateInstance<EncryptCommand>();

            // Act
            var exitCode = await encryptCommand.Parse(["-i", inputPath, "-p", Password, "--cipher", cipherName]).InvokeAsync();

            // Assert
            exitCode.Should().Be(ExitCodes.Success);
            var encrypted = await File.ReadAllBytesAsync(inputPath + ".encrypted");
            encrypted[CipherHeaderOffset].Should().Be((byte)expectedCipher);
        }
    }
}
