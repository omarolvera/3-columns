using System.Data.Common;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace SSISDependencyScanner;

public sealed class PackageScanner
{
    private static readonly HashSet<string> Excluded = new(StringComparer.OrdinalIgnoreCase)
        { ".git", "bin", "obj", "packages", ".vs", "node_modules" };

    public ScanResult Scan(string root)
    {
        var result = new ScanResult();
        foreach (var file in Directory.EnumerateFiles(root, "*.*", SearchOption.AllDirectories))
        {
            if (file.Split(Path.DirectorySeparatorChar).Any(Excluded.Contains)) continue;
            var ext = Path.GetExtension(file).ToLowerInvariant();
            if (ext is not (".dtsx" or ".conmgr" or ".sql")) continue;

            result.FilesScanned++;
            try
            {
                if (ext == ".sql") ParseSqlFile(file, root, result);
                else ParseSsisXml(file, root, result);
            }
            catch (Exception ex)
            {
                result.Warnings.Add(new ScanWarning { Severity = "ERROR", File = Relative(file, root), Message = ex.Message });
            }
        }

        var unique = result.Dependencies
            .GroupBy(d => $"{d.Server}|{d.Database}|{d.Schema}|{d.ObjectName}|{d.Operation}|{d.SourceFile}|{d.Line}|{d.TaskName}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First()).ToList();
        result.Dependencies.Clear();
        result.Dependencies.AddRange(unique);
        return result;
    }

    private static void ParseSqlFile(string file, string root, ScanResult result)
    {
        var sql = File.ReadAllText(file);
        try
        {
            result.Dependencies.AddRange(SqlDependencyParser.Parse(sql, Relative(file, root), "", database: ""));
        }
        catch (Exception ex)
        {
            result.Warnings.Add(new ScanWarning { File = Relative(file, root), Message = $"SQL parsing incomplete: {ex.Message}" });
            if (Regex.IsMatch(sql, @"\b(EXEC|sp_executesql)\b", RegexOptions.IgnoreCase))
                result.Warnings.Add(new ScanWarning { File = Relative(file, root), Message = "Stored procedure or dynamic SQL may contain dependencies not visible in this file." });
        }
    }

    private static void ParseSsisXml(string file, string root, ScanResult result)
    {
        var relative = Relative(file, root);
        var package = Path.GetFileName(file);
        bool isPackage = Path.GetExtension(file).Equals(".dtsx", StringComparison.OrdinalIgnoreCase);
        if (isPackage) result.Packages.Add(relative);

        var doc = XDocument.Load(file, LoadOptions.PreserveWhitespace);

        // First pass: collect every ConnectionManager by its DTSID. Do not rely on XML order.
        var connectionsById = new Dictionary<string, ConnectionInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var cm in doc.Descendants().Where(IsConnectionManagerDefinition))
        {
            var id = NormalizeId(Attr(cm, "DTSID", "ID"));
            var name = Attr(cm, "ObjectName", "Name");
            if (string.IsNullOrWhiteSpace(name)) name = "ConnectionManager";

            // SSIS stores ConnectionString either as an attribute or as a nested property.
            var conn = Attr(cm, "ConnectionString");
            if (string.IsNullOrWhiteSpace(conn))
            {
                var property = cm.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("ConnectionString", StringComparison.OrdinalIgnoreCase));
                conn = property?.Value ?? (property is null ? "" : Attr(property, "Value"));
            }
            if (string.IsNullOrWhiteSpace(conn))
                conn = cm.DescendantsAndSelf().SelectMany(e => e.Attributes())
                    .FirstOrDefault(a => a.Name.LocalName.Equals("ConnectionString", StringComparison.OrdinalIgnoreCase))?.Value ?? "";

            var parsed = ParseConnectionString(conn);
            var info = new ConnectionInfo
            {
                Package = package, Name = name, Id = id, Server = parsed.server,
                Database = parsed.database, Provider = parsed.provider,
                SourceFile = relative, SafeConnectionString = MaskSecrets(conn)
            };
            result.Connections.Add(info);
            if (!string.IsNullOrWhiteSpace(id)) connectionsById[id] = info;
        }

        // Second pass: Execute SQL Tasks. SQLTask:Connection references the DTSID, not the name.
        foreach (var task in doc.Descendants().Where(IsExecuteSqlTask))
        {
            var taskName = Attr(task, "ObjectName", "Name");
            var taskId = NormalizeId(Attr(task, "DTSID", "ID"));
            var sqlTaskData = task.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("SqlTaskData", StringComparison.OrdinalIgnoreCase));
            if (sqlTaskData is null) continue;

            var connectionId = NormalizeId(Attr(sqlTaskData, "Connection"));
            ConnectionInfo? connection = null;
            if (!string.IsNullOrWhiteSpace(connectionId)) connectionsById.TryGetValue(connectionId, out connection);

            // In SSIS DTSX, SqlStatementSource is commonly an XML ATTRIBUTE, not an element.
            var sql = Attr(sqlTaskData, "SqlStatementSource", "SQLStatementSource");
            if (string.IsNullOrWhiteSpace(sql))
            {
                var sqlNode = sqlTaskData.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("SqlStatementSource", StringComparison.OrdinalIgnoreCase));
                sql = sqlNode?.Value ?? "";
            }
            if (string.IsNullOrWhiteSpace(sql)) continue;

            if (connection is null)
            {
                result.Warnings.Add(new ScanWarning
                {
                    File = relative,
                    Message = $"ExecuteSQLTask '{taskName}' (DTSID {taskId}) references connection DTSID '{connectionId}', but no matching ConnectionManager was found in this XML file. Server/database context will be inferred only from fully qualified SQL names."
                });
            }

            try
            {
                var parsedDependencies = SqlDependencyParser.Parse(sql, relative, package,
                    connection?.Server ?? "", connection?.Database ?? "");
                foreach (var dep in parsedDependencies)
                {
                    dep.TaskName = taskName;
                    dep.ConnectionManager = connection?.Name ?? "";
                    dep.ConnectionId = connectionId;
                    result.Dependencies.Add(dep);
                }
            }
            catch (Exception ex)
            {
                result.Warnings.Add(new ScanWarning
                {
                    File = relative,
                    Message = $"Embedded SQL in ExecuteSQLTask '{taskName}' could not be fully parsed: {ex.Message}"
                });
            }
        }

        // Retain support for SQL text stored as elements by other SSIS task/component types.
        var taskSqlElements = doc.Descendants().Where(e =>
            new[] { "SQLCommand", "CommandText" }.Contains(e.Name.LocalName, StringComparer.OrdinalIgnoreCase));
        foreach (var el in taskSqlElements)
        {
            var sql = el.Value;
            if (string.IsNullOrWhiteSpace(sql)) continue;
            try
            {
                result.Dependencies.AddRange(SqlDependencyParser.Parse(sql, relative, package));
            }
            catch (Exception ex)
            {
                result.Warnings.Add(new ScanWarning { File = relative, Message = $"Embedded SQL could not be fully parsed: {ex.Message}" });
            }
        }

        if (doc.Descendants().Any(e => e.Name.LocalName.Contains("ScriptTask", StringComparison.OrdinalIgnoreCase)))
            result.Warnings.Add(new ScanWarning { File = relative, Message = "Script Task detected; its code was not analyzed for database dependencies." });

        if (doc.Descendants().Any(e => e.Value.Contains("@[", StringComparison.Ordinal) || e.Value.Contains("$Project::", StringComparison.Ordinal)) ||
            doc.Descendants().Attributes().Any(a => a.Value.Contains("@[", StringComparison.Ordinal) || a.Value.Contains("$Project::", StringComparison.Ordinal)))
            result.Warnings.Add(new ScanWarning { File = relative, Message = "SSIS expressions/parameters detected; runtime values may change connections or SQL. Static ConnectionString values are reported where available." });
    }

    private static bool IsConnectionManagerDefinition(XElement e) =>
        e.Name.LocalName.Equals("ConnectionManager", StringComparison.OrdinalIgnoreCase) &&
        (e.Attributes().Any(a => a.Name.LocalName.Equals("DTSID", StringComparison.OrdinalIgnoreCase)) ||
         e.Attributes().Any(a => a.Name.LocalName.Equals("CreationName", StringComparison.OrdinalIgnoreCase)));

    private static bool IsExecuteSqlTask(XElement e)
    {
        if (!e.Name.LocalName.Equals("Executable", StringComparison.OrdinalIgnoreCase)) return false;
        var creation = Attr(e, "CreationName", "ExecutableType");
        return creation.Contains("ExecuteSQLTask", StringComparison.OrdinalIgnoreCase) ||
               e.Descendants().Any(x => x.Name.LocalName.Equals("SqlTaskData", StringComparison.OrdinalIgnoreCase));
    }

    private static string Attr(XElement element, params string[] names)
    {
        foreach (var name in names)
        {
            var value = element.Attributes().FirstOrDefault(a => a.Name.LocalName.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value;
            if (!string.IsNullOrWhiteSpace(value)) return value;
        }
        return "";
    }

    private static string NormalizeId(string value) => value.Trim().Trim('{', '}').Trim();

    private static (string server, string database, string provider) ParseConnectionString(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return ("", "", "");
        try
        {
            var b = new DbConnectionStringBuilder { ConnectionString = value };
            string Get(params string[] keys)
            {
                foreach (var key in keys) if (b.TryGetValue(key, out var v)) return Convert.ToString(v) ?? "";
                return "";
            }
            return (Get("Data Source", "Server", "Address", "Addr", "Network Address"),
                    Get("Initial Catalog", "Database"), Get("Provider"));
        }
        catch { return ("", "", ""); }
    }

    private static string MaskSecrets(string value)
    {
        try
        {
            var b = new DbConnectionStringBuilder { ConnectionString = value };
            foreach (var key in b.Keys.Cast<string>().Where(k => k.Contains("password", StringComparison.OrdinalIgnoreCase) || k.Equals("pwd", StringComparison.OrdinalIgnoreCase)).ToList())
                b[key] = "********";
            return b.ConnectionString;
        }
        catch { return Regex.Replace(value, @"(?i)(password|pwd)\s*=\s*[^;]*", "$1=********"); }
    }

    private static string Relative(string file, string root) => Path.GetRelativePath(root, file);
}
