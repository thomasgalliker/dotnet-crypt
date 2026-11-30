namespace Crypt.CLI.Tests.Utils
{
    /// <summary>
    /// A unique temporary folder that is deleted when disposed.
    /// </summary>
    public sealed class TempDirectory : IDisposable
    {
        public TempDirectory()
        {
            this.Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "Crypt.CLI.Tests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(this.Path);
        }

        public string Path { get; }

        public string Combine(params string[] paths)
        {
            return System.IO.Path.Combine([this.Path, .. paths]);
        }

        public string WriteFile(string relativePath, byte[] content)
        {
            var filePath = this.Combine(relativePath);
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(filePath)!);
            File.WriteAllBytes(filePath, content);
            return filePath;
        }

        public void Dispose()
        {
            if (Directory.Exists(this.Path))
            {
                Directory.Delete(this.Path, recursive: true);
            }
        }
    }
}
