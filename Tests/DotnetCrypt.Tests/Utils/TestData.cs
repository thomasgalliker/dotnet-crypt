namespace Crypt.Tests.Utils
{
    internal static class TestData
    {
        internal const string Password = "correct horse battery staple";
        internal const string WrongPassword = "wrong password";

        /// <summary>
        /// Few iterations keep the tests fast; the format and code paths are the same as with the default.
        /// </summary>
        internal static readonly EncryptionOptions FastOptions = new EncryptionOptions { Iterations = EncryptionOptions.MinIterations };

        internal static TheoryData<CipherAlgorithm> Ciphers => new TheoryData<CipherAlgorithm>(Enum.GetValues<CipherAlgorithm>());

        internal static byte[] RandomBytes(int length, int seed = 42)
        {
            var bytes = new byte[length];
            new Random(seed).NextBytes(bytes);
            return bytes;
        }
    }
}
