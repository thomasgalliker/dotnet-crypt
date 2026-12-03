namespace Crypt.Tests
{
    /// <summary>
    /// The tests in this file work on real files in a temporary folder.
    /// </summary>
    public partial class CryptoHelperTests
    {
        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task EncryptFileAsync_DecryptFileAsync_File_RestoresFile()
        {
            // Arrange
            using var temp = new TempDirectory();
            var content = TestData.RandomBytes(200_000);
            var inputPath = temp.WriteFile("secrets.bin", content);

            // Act
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, TestData.Password, TestData.FastOptions);
            File.Delete(inputPath);
            var decryptedPath = await CryptoHelper.DecryptFileAsync(encryptedPath, null, TestData.Password);

            // Assert
            encryptedPath.Should().Be(inputPath + ".encrypted");
            decryptedPath.Should().Be(inputPath);
            (await File.ReadAllBytesAsync(decryptedPath)).Should().Equal(content);
            Directory.GetFileSystemEntries(temp.Path).Should().BeEquivalentTo(inputPath, encryptedPath);
        }

        [Theory]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        [MemberData(nameof(Ciphers))]
        public async Task EncryptFileAsync_DecryptFileAsync_Folder_RestoresFolder(CipherAlgorithm cipher)
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.Combine("folder");
            temp.WriteFile(Path.Combine("folder", "a.txt"), "hello"u8.ToArray());
            temp.WriteFile(Path.Combine("folder", "sub", "b.bin"), TestData.RandomBytes(150_000));
            temp.WriteFile(Path.Combine("folder", "sub", "deeper", "empty.txt"), []);
            Directory.CreateDirectory(temp.Combine("folder", "empty-folder"));
            var outputPath = temp.Combine("restored");
            var options = TestData.FastOptions with { Cipher = cipher };

            // Act
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, TestData.Password, options);
            await CryptoHelper.DecryptFileAsync(encryptedPath, outputPath, TestData.Password);

            // Assert
            AssertDirectoriesEqual(inputPath, outputPath);
            Directory.GetFileSystemEntries(temp.Path).Should().BeEquivalentTo(inputPath, encryptedPath, outputPath);
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task EncryptFileAsync_Folder_DoesNotRevealFileNames()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.Combine("folder");
            temp.WriteFile(Path.Combine("folder", "very-secret-name.txt"), "hello"u8.ToArray());

            // Act
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, TestData.Password, TestData.FastOptions);

            // Assert
            (await File.ReadAllBytesAsync(encryptedPath)).AsSpan().IndexOf("very-secret-name"u8).Should().Be(-1);
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task EncryptFileAsync_InputDoesNotExist_ThrowsFileNotFoundException()
        {
            // Arrange
            using var temp = new TempDirectory();

            // Act
            var action = () => CryptoHelper.EncryptFileAsync(temp.Combine("missing"), null, TestData.Password, TestData.FastOptions);

            // Assert
            await action.Should().ThrowAsync<FileNotFoundException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task EncryptFileAsync_OutputExists_ThrowsIOExceptionAndKeepsOutput()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.WriteFile("a.txt", "new"u8.ToArray());
            var outputPath = temp.WriteFile("a.txt.encrypted", "existing"u8.ToArray());

            // Act
            var action = () => CryptoHelper.EncryptFileAsync(inputPath, null, TestData.Password, TestData.FastOptions);

            // Assert
            await action.Should().ThrowAsync<IOException>();
            (await File.ReadAllTextAsync(outputPath)).Should().Be("existing");
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task EncryptFileAsync_OutputExistsWithOverwrite_ReplacesOutput()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.WriteFile("a.txt", "new"u8.ToArray());
            var outputPath = temp.WriteFile("a.txt.encrypted", "existing"u8.ToArray());
            var options = TestData.FastOptions with { Overwrite = true };

            // Act
            await CryptoHelper.EncryptFileAsync(inputPath, outputPath, TestData.Password, options);

            // Assert
            var decryptedPath = await CryptoHelper.DecryptFileAsync(outputPath, temp.Combine("b.txt"), TestData.Password);
            (await File.ReadAllTextAsync(decryptedPath)).Should().Be("new");
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task EncryptFileAsync_OutputInsideEncryptedFolder_ThrowsArgumentException()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.Combine("folder");
            temp.WriteFile(Path.Combine("folder", "a.txt"), "hello"u8.ToArray());

            // Act
            var action = () => CryptoHelper.EncryptFileAsync(inputPath, Path.Combine(inputPath, "out.encrypted"), TestData.Password, TestData.FastOptions);

            // Assert
            await action.Should().ThrowAsync<ArgumentException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task DecryptFileAsync_WrongPassword_ThrowsInvalidPasswordExceptionAndWritesNothing()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.WriteFile("a.txt", "hello"u8.ToArray());
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, TestData.Password, TestData.FastOptions);
            File.Delete(inputPath);

            // Act
            var action = () => CryptoHelper.DecryptFileAsync(encryptedPath, null, TestData.WrongPassword);

            // Assert
            await action.Should().ThrowAsync<InvalidPasswordException>();
            Directory.GetFileSystemEntries(temp.Path).Should().BeEquivalentTo(encryptedPath);
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task DecryptFileAsync_TamperedFile_ThrowsInvalidEncryptedDataExceptionAndWritesNothing()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.WriteFile("a.bin", TestData.RandomBytes(200_000));
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, TestData.Password, TestData.FastOptions);
            await FlipLastByteAsync(encryptedPath);

            // Act
            var action = () => CryptoHelper.DecryptFileAsync(encryptedPath, temp.Combine("restored.bin"), TestData.Password);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
            Directory.GetFileSystemEntries(temp.Path).Should().BeEquivalentTo(inputPath, encryptedPath);
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task DecryptFileAsync_TamperedFolder_ThrowsInvalidEncryptedDataExceptionAndWritesNothing()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.Combine("folder");
            temp.WriteFile(Path.Combine("folder", "a.bin"), TestData.RandomBytes(200_000));
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, TestData.Password, TestData.FastOptions);
            await FlipLastByteAsync(encryptedPath);

            // Act
            var action = () => CryptoHelper.DecryptFileAsync(encryptedPath, temp.Combine("restored"), TestData.Password);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
            Directory.GetFileSystemEntries(temp.Path).Should().BeEquivalentTo(inputPath, encryptedPath);
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task DecryptFileAsync_FolderExists_ThrowsIOException()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.Combine("folder");
            temp.WriteFile(Path.Combine("folder", "a.txt"), "hello"u8.ToArray());
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, TestData.Password, TestData.FastOptions);

            // Act
            var action = () => CryptoHelper.DecryptFileAsync(encryptedPath, null, TestData.Password);

            // Assert
            await action.Should().ThrowAsync<IOException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task DecryptFileAsync_FolderExistsWithOverwrite_ReplacesFolder()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.Combine("folder");
            temp.WriteFile(Path.Combine("folder", "a.txt"), "original"u8.ToArray());
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, TestData.Password, TestData.FastOptions);
            temp.WriteFile(Path.Combine("folder", "a.txt"), "changed"u8.ToArray());
            temp.WriteFile(Path.Combine("folder", "added.txt"), "added"u8.ToArray());
            var options = EncryptionOptions.Default with { Overwrite = true };

            // Act
            await CryptoHelper.DecryptFileAsync(encryptedPath, null, TestData.Password, options);

            // Assert
            Directory.GetFiles(inputPath).Should().BeEquivalentTo(Path.Combine(inputPath, "a.txt"));
            (await File.ReadAllTextAsync(Path.Combine(inputPath, "a.txt"))).Should().Be("original");
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task DecryptFileAsync_NoExtensionAndNoOutputPath_ThrowsArgumentException()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.WriteFile("a.txt", "hello"u8.ToArray());
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, temp.Combine("a.bin"), TestData.Password, TestData.FastOptions);

            // Act
            var action = () => CryptoHelper.DecryptFileAsync(encryptedPath, null, TestData.Password);

            // Assert
            await action.Should().ThrowAsync<ArgumentException>();
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task DecryptStreamAsync_EncryptedFolder_ThrowsInvalidEncryptedDataException()
        {
            // Arrange
            using var temp = new TempDirectory();
            var inputPath = temp.Combine("folder");
            temp.WriteFile(Path.Combine("folder", "a.txt"), "hello"u8.ToArray());
            var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, null, TestData.Password, TestData.FastOptions);
            await using var input = File.OpenRead(encryptedPath);

            // Act
            var action = () => CryptoHelper.DecryptStreamAsync(input, Stream.Null, TestData.Password);

            // Assert
            await action.Should().ThrowAsync<InvalidEncryptedDataException>();
        }

        private static async Task FlipLastByteAsync(string path)
        {
            var bytes = await File.ReadAllBytesAsync(path);
            bytes[^1] ^= 0x01;
            await File.WriteAllBytesAsync(path, bytes);
        }

        private static void AssertDirectoriesEqual(string expected, string actual)
        {
            static string[] GetEntries(string root) => Directory
                .GetFileSystemEntries(root, "*", SearchOption.AllDirectories)
                .Select(p => Path.GetRelativePath(root, p))
                .Order(StringComparer.Ordinal)
                .ToArray();

            var expectedEntries = GetEntries(expected);
            GetEntries(actual).Should().Equal(expectedEntries);

            foreach (var file in expectedEntries.Where(e => File.Exists(Path.Combine(expected, e))))
            {
                File.ReadAllBytes(Path.Combine(actual, file)).Should().Equal(File.ReadAllBytes(Path.Combine(expected, file)), because: file);
            }
        }
    }
}
