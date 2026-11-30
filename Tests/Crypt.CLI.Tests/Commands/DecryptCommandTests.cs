using Crypt.CLI.Commands;
using Crypt.CLI.Passwords;

namespace Crypt.CLI.Tests.Commands
{
    /// <summary>
    /// Checks the main features of the decrypt command. The decryption itself is tested in Crypt.Tests.
    /// </summary>
    public class DecryptCommandTests
    {
        private const string Password = "correct horse battery staple";

        /// <summary>
        /// Encrypted test files use few iterations to keep the tests fast; decryption reads them from the file header.
        /// </summary>
        private static readonly EncryptionOptions FastOptions = new EncryptionOptions { Iterations = EncryptionOptions.MinIterations };

        private readonly AutoMocker autoMocker;

        public DecryptCommandTests(ITestOutputHelper testOutputHelper)
        {
            this.autoMocker = new AutoMocker();
            this.autoMocker.Use<ILogger<DecryptCommand>>(new TestOutputHelperLogger<DecryptCommand>(testOutputHelper));
            this.autoMocker.Use<ILogger<PasswordResolver>>(new TestOutputHelperLogger<PasswordResolver>(testOutputHelper));
            this.autoMocker.Use(this.autoMocker.CreateInstance<PasswordResolver>());
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task InvokeAsync_File_RestoresFileAndReturnsSuccess()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.WriteFile("a.txt", "hello"u8.ToArray());
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, Password, FastOptions);
            File.Delete(inputPath);
            var decryptCommand = this.autoMocker.CreateInstance<DecryptCommand>();

            // Act
            var exitCode = await decryptCommand.Parse(["-i", encryptedPath, "-p", Password]).InvokeAsync();

            // Assert
            exitCode.Should().Be(ExitCodes.Success);
            (await File.ReadAllTextAsync(inputPath)).Should().Be("hello");
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task InvokeAsync_Folder_RestoresFolderToOutputPath()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.Combine("folder");
            temp.WriteFile(Path.Combine("folder", "sub", "a.txt"), "hello"u8.ToArray());
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, Password, FastOptions);
            var outputPath = temp.Combine("restored");
            var decryptCommand = this.autoMocker.CreateInstance<DecryptCommand>();

            // Act
            var exitCode = await decryptCommand.Parse(["-i", encryptedPath, "-o", outputPath, "-p", Password]).InvokeAsync();

            // Assert
            exitCode.Should().Be(ExitCodes.Success);
            (await File.ReadAllTextAsync(Path.Combine(outputPath, "sub", "a.txt"))).Should().Be("hello");
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task InvokeAsync_WrongPassword_ReturnsInvalidPasswordExitCode()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.WriteFile("a.txt", "hello"u8.ToArray());
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, Password, FastOptions);
            File.Delete(inputPath);
            var decryptCommand = this.autoMocker.CreateInstance<DecryptCommand>();

            // Act
            var exitCode = await decryptCommand.Parse(["-i", encryptedPath, "-p", "wrong password"]).InvokeAsync();

            // Assert
            exitCode.Should().Be(ExitCodes.InvalidPassword);
            Directory.GetFileSystemEntries(temp.Path).Should().BeEquivalentTo(encryptedPath);
        }
    }
}
