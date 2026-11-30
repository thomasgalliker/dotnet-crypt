using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Console;

namespace Crypt.CLI.Logging
{
    /// <summary>
    /// Writes log messages as plain text: no colors, timestamps or category names.
    /// Warnings and errors are prefixed with "Warning:" or "Error:".
    /// </summary>
    public sealed class PlainConsoleFormatter : ConsoleFormatter
    {
        /// <summary>
        /// The name to select this formatter with <see cref="ConsoleLoggerOptions.FormatterName"/>.
        /// </summary>
        public const string FormatterName = "plain";

        /// <summary>
        /// Initializes a new instance of the <see cref="PlainConsoleFormatter"/> class.
        /// </summary>
        public PlainConsoleFormatter()
            : base(FormatterName)
        {
        }

        /// <inheritdoc />
        public override void Write<TState>(in LogEntry<TState> logEntry, IExternalScopeProvider? scopeProvider, TextWriter textWriter)
        {
            var message = logEntry.Formatter(logEntry.State, logEntry.Exception);
            if (string.IsNullOrEmpty(message))
            {
                return;
            }

            textWriter.Write(GetPrefix(logEntry.LogLevel));
            textWriter.WriteLine(message);
        }

        private static string GetPrefix(LogLevel logLevel)
        {
            return logLevel switch
            {
                LogLevel.Warning => "Warning: ",
                LogLevel.Error or LogLevel.Critical => "Error: ",
                _ => string.Empty,
            };
        }
    }
}
