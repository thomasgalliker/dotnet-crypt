namespace Crypt.CLI
{
    /// <summary>
    /// The command line names of the <see cref="CipherAlgorithm"/> values.
    /// </summary>
    public static class CipherNames
    {
        private static readonly Dictionary<string, CipherAlgorithm> Algorithms = new Dictionary<string, CipherAlgorithm>(StringComparer.OrdinalIgnoreCase)
        {
            ["aes128-gcm"] = CipherAlgorithm.Aes128Gcm,
            ["aes192-gcm"] = CipherAlgorithm.Aes192Gcm,
            ["aes256-gcm"] = CipherAlgorithm.Aes256Gcm,
            ["chacha20-poly1305"] = CipherAlgorithm.ChaCha20Poly1305,
        };

        /// <summary>
        /// All accepted names.
        /// </summary>
        public static IEnumerable<string> Names => Algorithms.Keys;

        /// <summary>
        /// Returns the algorithm for <paramref name="name"/> (case-insensitive).
        /// </summary>
        /// <exception cref="ArgumentException"><paramref name="name"/> is unknown.</exception>
        public static CipherAlgorithm Parse(string name)
        {
            if (Algorithms.TryGetValue(name, out var algorithm))
            {
                return algorithm;
            }

            throw new ArgumentException($"Unknown cipher '{name}'. Use one of: {string.Join(", ", Names)}.", nameof(name));
        }

        /// <summary>
        /// Returns the command line name of <paramref name="algorithm"/>.
        /// </summary>
        public static string GetName(CipherAlgorithm algorithm)
        {
            return Algorithms.First(a => a.Value == algorithm).Key;
        }
    }
}
