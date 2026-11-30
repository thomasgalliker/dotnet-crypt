using Crypt.Internals;

namespace Crypt.Tests.Internals
{
    public class FileSystemHelperTests
    {
        [Theory]
        [Trait(Traits.Category, Traits.UnitTests)]
        [InlineData("a", "a", true)]
        [InlineData("a/b", "a", true)]
        [InlineData("a/b/c.txt", "a", true)]
        [InlineData("a", "a/b", false)]
        [InlineData("ab", "a", false)]
        [InlineData("..a", "a", false)]
        [InlineData("b", "a", false)]
        public void IsSameOrInside_Paths_ReturnsExpectedResult(string path, string directory, bool expected)
        {
            // Arrange
            var root = Path.GetTempPath();

            // Act
            var result = FileSystemHelper.IsSameOrInside(Path.Combine(root, path), Path.Combine(root, directory));

            // Assert
            result.Should().Be(expected);
        }

        [Fact]
        [Trait(Traits.Category, Traits.UnitTests)]
        public void NormalizePath_TrailingSeparator_IsRemoved()
        {
            // Arrange
            var path = Path.Combine(Path.GetTempPath(), "folder");

            // Act
            var normalized = FileSystemHelper.NormalizePath(path + Path.DirectorySeparatorChar);

            // Assert
            normalized.Should().Be(path);
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public void GetRealPath_PathThroughSymbolicLink_ReturnsTargetPath()
        {
            // Arrange
            using var temp = new TempDirectory();
            var target = Directory.CreateDirectory(temp.Combine("target")).FullName;
            Directory.CreateSymbolicLink(temp.Combine("link"), target);

            // Act
            var realPath = FileSystemHelper.GetRealPath(temp.Combine("link", "child"));

            // Assert
            realPath.Should().Be(Path.Combine(FileSystemHelper.GetRealPath(target), "child"));
            realPath.Should().NotContain("link");
        }

        [Fact]
        [Trait(Traits.Category, Traits.IntegrationTests)]
        public async Task WriteFileAtomicallyAsync_WriteFails_LeavesNoFiles()
        {
            // Arrange
            using var temp = new TempDirectory();
            var target = temp.Combine("out.bin");

            // Act
            var action = () => FileSystemHelper.WriteFileAtomicallyAsync(
                target,
                async stream =>
                {
                    await stream.WriteAsync(new byte[100]);
                    throw new IOException("Simulated failure");
                },
                CancellationToken.None);

            // Assert
            await action.Should().ThrowAsync<IOException>();
            Directory.GetFileSystemEntries(temp.Path).Should().BeEmpty();
        }
    }
}
