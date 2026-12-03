
using System.Data.Common;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace SSISDependencyScanner;

public sealed class PackageScanner
{
    private static readonly HashSet<string> Excluded = new(
        StringComparer.OrdinalIgnoreCase)
    {
        ".git", "bin", "obj", "packages",
        ".vs", "node_modules"
    };

    public ScanResult Scan(string root)
    {
        var result = new ScanResult();

        foreach (var file in Directory.EnumerateFiles(
            root, "*.*", SearchOption.AllDirectories))
        {
            if (file.Split(Path.DirectorySeparatorChar)
                .Any(Excluded.Contains))
                continue;

            var ext = Path.GetExtension(file).ToLowerInvariant();

            if (ext is not (".dtsx" or ".conmgr" or ".sql"))
                continue;

            result.FilesScanned++;

            try
            {
                if (ext == ".sql")
                {
                    ParseSqlFile(file, root, result);
                }
                else
                {
                    ParseSsisXml(file, root, result);
                }
            }
            catch (Exception ex)
            {
                result.Warnings.Add(new ScanWarning
                {
                    Severity = "ERROR",
                    File = Relative(file, root),
                    Message = ex.Message
                });
            }
        }

        var unique = result.Dependencies
            .GroupBy(d =>
                $"{d.Server}|{d.Database}|{d.Schema}|" +
                $"{d.ObjectName}|{d.Operation}|{d.SourceFile}|{d.Line}",
                StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        result.Dependencies.Clear();
        result.Dependencies.AddRange(unique);

        return result;
    }

    private static void ParseSqlFile(
        string file, string root, ScanResult result)
    {
        var sql = File.ReadAllText(file);

        try
        {
            result.Dependencies.AddRange(
                SqlDependencyParser.Parse(
                    sql, Relative(file, root), ""));
        }
        catch (Exception ex)
        {
            result.Warnings.Add(new ScanWarning
            {
                File = Relative(file, root),
                Message = $"SQL parsing incomplete: {ex.Message}"
            });
        }
    }

    private static void ParseSsisXml(
        string file, string root, ScanResult result)
    {
        var relative = Relative(file, root);
        var package = Path.GetFileName(file);

        var doc = XDocument.Load(file);

        if (Path.GetExtension(file)
            .Equals(".dtsx", StringComparison.OrdinalIgnoreCase))
        {
            result.Packages.Add(relative);
        }

        // STEP 1: Read Connection Managers and build DTSID map.

        var connections = new Dictionary<string, ConnectionInfo>(
            StringComparer.OrdinalIgnoreCase);

        var managerElements = doc.Descendants()
            .Where(e =>
                e.Name.LocalName == "ConnectionManager" &&
                !string.IsNullOrWhiteSpace(GetAttribute(e, "DTSID")));

        foreach (var manager in managerElements)
        {
            var dtsId = GetAttribute(manager, "DTSID");
            var name = GetAttribute(manager, "ObjectName");

            var connectionString =
                ReadNamedValue(manager, "ConnectionString");

            if (string.IsNullOrWhiteSpace(connectionString))
            {
                result.Warnings.Add(new ScanWarning
                {
                    File = relative,
                    Message = $"Connection Manager {name} has no readable ConnectionString."
                });
                continue;
            }

            var parsed = ParseConnectionString(connectionString);

            var connection = new ConnectionInfo
            {
                DtsId = NormalizeId(dtsId),
                Package = package,
                Name = name,
                Server = parsed.server,
                Database = parsed.database,
                Provider = parsed.provider,
                SourceFile = relative,
                SafeConnectionString = MaskSecrets(connectionString)
            };

            connections[connection.DtsId] = connection;
            result.Connections.Add(connection);
        }

        // STEP 2: Find SQL statement sources.
        // Supports XML elements, attributes and DTS:Property elements.

        var sqlNodes = doc.Descendants()
            .Where(e =>
                e.Name.LocalName == "SqlStatementSource" ||
                HasPropertyName(e, "SqlStatementSource"))
            .ToList();

        foreach (var sqlNode in sqlNodes)
        {
            var sql = ReadNodeValue(sqlNode, "SqlStatementSource");

            if (string.IsNullOrWhiteSpace(sql))
                continue;

            // Find the executable that owns this SQL statement.
            var executable = sqlNode.AncestorsAndSelf()
                .FirstOrDefault(e =>
                    e.Name.LocalName == "Executable");

            executable ??= sqlNode.Parent ?? doc.Root;

            // STEP 3: Find the referenced Connection Manager DTSID.

            var referencedIds = FindConnectionReferences(executable);

            ConnectionInfo? connection = null;

            foreach (var id in referencedIds)
            {
                if (connections.TryGetValue(
                    NormalizeId(id), out connection))
                    break;
            }

            if (connection == null && connections.Count == 1)
            {
                // Safe fallback only when there is exactly one connection.
                connection = connections.Values.First();
            }

            if (connection == null)
            {
                result.Warnings.Add(new ScanWarning
                {
                    File = relative,
                    Message =
                        "SQL statement found, but its Connection Manager " +
                        "could not be resolved through DTSID. " +
                        $"References found: {string.Join(", ", referencedIds)}"
                });
            }

            // STEP 4: Parse SQL using the matched server/database.

            try
            {
                var dependencies = SqlDependencyParser.Parse(
                    sql,
                    relative,
                    package,
                    connection?.Server ?? "",
                    connection?.Database ?? "");

                result.Dependencies.AddRange(dependencies);
            }
            catch (Exception ex)
            {
                result.Warnings.Add(new ScanWarning
                {
                    File = relative,
                    Message =
                        $"SQL statement could not be parsed: {ex.Message}"
                });
            }
        }

        // STEP 5: Report additional unresolved SSIS components.

        if (doc.Descendants().Any(e =>
            e.Name.LocalName.Contains(
                "ScriptTask", StringComparison.OrdinalIgnoreCase)))
        {
            result.Warnings.Add(new ScanWarning
            {
                File = relative,
                Message =
                    "Script Task detected. Its internal code was not analyzed."
            });
        }

        if (doc.Descendants().Any(e =>
            e.Value.Contains("@[", StringComparison.Ordinal) ||
            e.Value.Contains("$Project::", StringComparison.Ordinal)))
        {
            result.Warnings.Add(new ScanWarning
            {
                File = relative,
                Message =
                    "SSIS expressions or parameters detected. " +
                    "Runtime values may change SQL or connections."
            });
        }
    }

    // Reads either:
    // <DTS:Property DTS:Name="ConnectionString">...</DTS:Property>
    // or an attribute named ConnectionString.

    private static string ReadNamedValue(
        XElement scope, string propertyName)
    {
        foreach (var element in scope.DescendantsAndSelf())
        {
            var attribute = element.Attributes()
                .FirstOrDefault(a =>
                    a.Name.LocalName.Equals(
                        propertyName,
                        StringComparison.OrdinalIgnoreCase));

            if (attribute != null)
                return attribute.Value.Trim();

            if (HasPropertyName(element, propertyName))
                return element.Value.Trim();

            if (element.Name.LocalName.Equals(
                propertyName,
                StringComparison.OrdinalIgnoreCase))
                return element.Value.Trim();
        }

        return "";
    }

    private static string ReadNodeValue(
        XElement node, string propertyName)
    {
        var directAttribute = node.Attributes()
            .FirstOrDefault(a =>
                a.Name.LocalName.Equals(
                    propertyName,
                    StringComparison.OrdinalIgnoreCase));

        if (directAttribute != null)
            return directAttribute.Value.Trim();

        if (HasPropertyName(node, propertyName))
            return node.Value.Trim();

        return node.Value.Trim();
    }

    private static bool HasPropertyName(
        XElement element, string propertyName)
    {
        var name = element.Attributes()
            .FirstOrDefault(a => a.Name.LocalName == "Name")
            ?.Value;

        return string.Equals(
            name, propertyName,
            StringComparison.OrdinalIgnoreCase);
    }

    private static string GetAttribute(
        XElement element, string attributeName)
    {
        return element.Attributes()
            .FirstOrDefault(a =>
                a.Name.LocalName.Equals(
                    attributeName,
                    StringComparison.OrdinalIgnoreCase))
            ?.Value.Trim() ?? "";
    }

    // Search the task's XML subtree for connection references.
    // Supports ConnectionManagerID, ConnectionManagerRef and
    // DTS:Connection elements containing a ConnectionManagerID property.

    private static List<string> FindConnectionReferences(
        XElement executable)
    {
        var references = new List<string>();

        foreach (var element in executable.DescendantsAndSelf())
        {
            foreach (var attribute in element.Attributes())
            {
                if (attribute.Name.LocalName.Contains(
                    "ConnectionManager",
                    StringComparison.OrdinalIgnoreCase))
                {
                    AddReference(references, attribute.Value);
                }
            }

            var propertyName = element.Attributes()
                .FirstOrDefault(a => a.Name.LocalName == "Name")
                ?.Value ?? "";

            if (propertyName.Contains(
                "ConnectionManager",
                StringComparison.OrdinalIgnoreCase))
            {
                AddReference(references, element.Value);
            }

            if (element.Name.LocalName.Contains(
                "ConnectionManagerRef",
                StringComparison.OrdinalIgnoreCase))
            {
                AddReference(
                    references,
                    GetAttribute(element, "DTSID"));
            }
        }

        return references.Distinct(
            StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void AddReference(
        List<string> references, string value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return;

        var normalized = NormalizeId(value);

        if (Guid.TryParse(normalized, out _))
            references.Add(normalized);
    }

    private static string NormalizeId(string value)
    {
        return (value ?? "")
            .Trim()
            .Trim('{', '}')
            .ToUpperInvariant();
    }

    private static (string server, string database, string provider)
        ParseConnectionString(string value)
    {
        try
        {
            var builder = new DbConnectionStringBuilder
            {
                ConnectionString = value
            };

            string Get(params string[] keys)
            {
                foreach (var key in keys)
                {
                    if (builder.TryGetValue(key, out var v))
                        return Convert.ToString(v) ?? "";
                }

                return "";
            }

            return (
                Get("Data Source", "Server", "Address",
                    "Addr", "Network Address"),
                Get("Initial Catalog", "Database"),
                Get("Provider")
            );
        }
        catch
        {
            return ("", "", "");
        }
    }

    private static string MaskSecrets(string value)
    {
        try
        {
            var builder = new DbConnectionStringBuilder
            {
                ConnectionString = value
            };

            foreach (var key in builder.Keys.Cast<string>()
                .Where(k =>
                    k.Contains("password",
                        StringComparison.OrdinalIgnoreCase) ||
                    k.Equals("pwd",
                        StringComparison.OrdinalIgnoreCase))
                .ToList())
            {
                builder[key] = "********";
            }

            return builder.ConnectionString;
        }
        catch
        {
            return Regex.Replace(
                value,
                @"(?i)(password|pwd)\s*=\s*[^;]*",
                "$1=********");
        }
    }

    private static string Relative(string file, string root)
    {
        return Path.GetRelativePath(root, file);
    }
}
