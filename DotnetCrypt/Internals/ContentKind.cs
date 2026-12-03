namespace Crypt.Internals
{
    /// <summary>
    /// What the encrypted payload contains.
    /// </summary>
    internal enum ContentKind : byte
    {
        /// <summary>
        /// The raw bytes of a single file or stream.
        /// </summary>
        File = 1,

        /// <summary>
        /// A tar archive of a folder.
        /// </summary>
        Directory = 2,
    }
}
