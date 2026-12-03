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
        var files = Directory.EnumerateFiles(root, "*.*", SearchOption.AllDirectories)
            .Where(file => !file.Split(Path.DirectorySeparatorChar).Any(Excluded.Contains))
            .Where(file => new[] { ".dtsx", ".conmgr", ".sql", ".dtproj", ".params" }.Contains(Path.GetExtension(file), StringComparer.OrdinalIgnoreCase))
            // Scan project/shared connection definitions before packages so their DTSIDs
            // can be resolved when a package references an external .conmgr file.
            .OrderBy(file => Path.GetExtension(file).Equals(".conmgr", StringComparison.OrdinalIgnoreCase) ||
                             Path.GetExtension(file).Equals(".dtproj", StringComparison.OrdinalIgnoreCase) ||
                             Path.GetExtension(file).Equals(".params", StringComparison.OrdinalIgnoreCase) ? 0 : 1)
            .ThenBy(file => file, StringComparer.OrdinalIgnoreCase).ToList();

        foreach (var file in files)
        {
            var ext = Path.GetExtension(file).ToLowerInvariant();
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
            .GroupBy(d => $"{d.Server}|{d.Database}|{d.Schema}|{d.ObjectName}|{d.Operation}|{d.SourceFile}|{d.Line}|{d.TaskName}|{d.SourceProperty}", StringComparer.OrdinalIgnoreCase)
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

        // Read package variables before connections: SSIS may build ConnectionString
        // and SQLCommand values from variables or expressions.
        var variables = ExtractVariables(doc);
        foreach (var shared in result.ProjectParameters)
            if (!variables.ContainsKey(shared.Key)) variables[shared.Key] = shared.Value;
        if (Path.GetExtension(file).Equals(".params", StringComparison.OrdinalIgnoreCase) ||
            Path.GetExtension(file).Equals(".dtproj", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var pair in variables) result.ProjectParameters[pair.Key] = pair.Value;
        }

        // Index Connection Managers by DTSID and refId. Data Flow components commonly
        // reference a connection through connectionManagerID rather than SQLTask:Connection.
        var connectionsById = new Dictionary<string, ConnectionInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var known in result.Connections)
        {
            if (!string.IsNullOrWhiteSpace(known.Id)) connectionsById[NormalizeId(known.Id)] = known;
        }
        foreach (var cm in doc.Descendants().Where(IsConnectionManagerDefinition))
        {
            var id = NormalizeId(Attr(cm, "DTSID", "ID"));
            var refId = Attr(cm, "refId");
            var name = Attr(cm, "ObjectName", "Name");
            if (string.IsNullOrWhiteSpace(name)) name = "ConnectionManager";

            var conn = Attr(cm, "ConnectionString");
            if (string.IsNullOrWhiteSpace(conn))
            {
                var property = cm.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("ConnectionString", StringComparison.OrdinalIgnoreCase));
                conn = property?.Value ?? (property is null ? "" : Attr(property, "Value"));
            }
            if (string.IsNullOrWhiteSpace(conn))
                conn = cm.DescendantsAndSelf().SelectMany(e => e.Attributes())
                    .FirstOrDefault(a => a.Name.LocalName.Equals("ConnectionString", StringComparison.OrdinalIgnoreCase))?.Value ?? "";

            conn = ResolveVariableTokens(conn, variables);
            var parsed = ParseConnectionString(conn);
            var info = new ConnectionInfo
            {
                Package = package, Name = name, Id = id, Server = parsed.server,
                Database = parsed.database, Provider = parsed.provider,
                SourceFile = relative, SafeConnectionString = MaskSecrets(conn)
            };
            if (!result.Connections.Any(c => c.Id.Equals(id, StringComparison.OrdinalIgnoreCase) &&
                                             c.SourceFile.Equals(relative, StringComparison.OrdinalIgnoreCase)))
                result.Connections.Add(info);
            if (!string.IsNullOrWhiteSpace(id)) connectionsById[id] = info;
            if (!string.IsNullOrWhiteSpace(refId)) connectionsById[NormalizeId(refId)] = info;
        }

        // Execute SQL Tasks: connection is the Connection Manager DTSID.
        foreach (var task in doc.Descendants().Where(IsExecuteSqlTask))
        {
            var taskName = Attr(task, "ObjectName", "Name");
            var taskId = NormalizeId(Attr(task, "DTSID", "ID"));
            var sqlTaskData = task.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("SqlTaskData", StringComparison.OrdinalIgnoreCase));
            if (sqlTaskData is null) continue;

            var connectionId = NormalizeId(Attr(sqlTaskData, "Connection"));
            connectionsById.TryGetValue(connectionId, out var connection);
            var sql = Attr(sqlTaskData, "SqlStatementSource", "SQLStatementSource");
            if (string.IsNullOrWhiteSpace(sql))
            {
                var sqlNode = sqlTaskData.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("SqlStatementSource", StringComparison.OrdinalIgnoreCase));
                sql = sqlNode?.Value ?? "";
            }

            var resolved = ResolveSqlText(sql, variables);
            if (string.IsNullOrWhiteSpace(resolved.Sql))
            {
                result.Warnings.Add(new ScanWarning { File = relative, Message = $"ExecuteSQLTask '{taskName}' has an empty or unresolved SqlStatementSource. Variables: {resolved.Variables}" });
                continue;
            }
            if (connection is null)
                result.Warnings.Add(new ScanWarning { File = relative, Message = $"ExecuteSQLTask '{taskName}' (DTSID {taskId}) references connection DTSID '{connectionId}', but no matching ConnectionManager was found. Server/database may remain unresolved." });

            AddParsedSql(result, resolved.Sql, relative, package, taskName, connection,
                connectionId, "SqlStatementSource", "Execute SQL Task", resolved.IsDynamic, resolved.Variables);
        }

        // SQL may live in a package variable and be referenced by a Data Flow
        // component through SqlCommandVariable or by an expression.
        foreach (var variableSql in ExtractSqlVariables(doc, variables))
        {
            AddParsedSql(result, variableSql.Sql, relative, package, variableSql.Name, null,
                "", "Variable:" + variableSql.Name, "SSIS Variable", variableSql.IsDynamic, variableSql.References);
        }

        // Data Flow and other component/task SQL properties. Handles <property name="SqlCommand">,
        // <Property Name="SQLCommand">, attributes, and DTS PropertyExpression nodes.
        foreach (var payload in ExtractSqlProperties(doc))
        {
            var owner = payload.Node.Ancestors().FirstOrDefault(a =>
                a.Name.LocalName.Equals("component", StringComparison.OrdinalIgnoreCase) ||
                a.Name.LocalName.Equals("Executable", StringComparison.OrdinalIgnoreCase));
            owner ??= payload.Node.Parent;
            var ownerName = owner is null ? "" : Attr(owner, "ObjectName", "Name", "refId");
            var connectionId = FindOwnerConnectionId(owner);
            connectionsById.TryGetValue(NormalizeId(connectionId), out var ownerConnection);
            if (!string.IsNullOrWhiteSpace(connectionId) && ownerConnection is null)
                result.Warnings.Add(new ScanWarning { File = relative, Message = $"Component '{ownerName}' property '{payload.PropertyName}' references connectionManagerID '{connectionId}', but no matching local/shared ConnectionManager was found." });
            var isVariableReference = payload.PropertyName.EndsWith("Variable", StringComparison.OrdinalIgnoreCase);
            var sqlPayload = isVariableReference ? ResolveVariableName(payload.Sql, variables) : payload.Sql;
            var resolved = ResolveSqlText(sqlPayload, variables);

            if (string.IsNullOrWhiteSpace(resolved.Sql))
            {
                result.Warnings.Add(new ScanWarning { File = relative, Message = $"SQL property '{payload.PropertyName}' on '{ownerName}' could not be resolved. Variables: {resolved.Variables}" });
                continue;
            }

            AddParsedSql(result, resolved.Sql, relative, package, ownerName, ownerConnection,
                connectionId, payload.PropertyName, payload.SourceKind, resolved.IsDynamic || isVariableReference,
                string.IsNullOrWhiteSpace(resolved.Variables) && isVariableReference ? payload.Sql : resolved.Variables);
        }

        if (doc.Descendants().Any(e => e.Name.LocalName.Contains("ScriptTask", StringComparison.OrdinalIgnoreCase)))
            result.Warnings.Add(new ScanWarning { File = relative, Message = "Script Task detected; its code was not analyzed for database dependencies." });

        if (doc.Descendants().Any(e => e.Name.LocalName.Contains("PropertyExpression", StringComparison.OrdinalIgnoreCase)) ||
            doc.Descendants().Attributes().Any(a => a.Value.Contains("@[", StringComparison.Ordinal) || a.Value.Contains("$Project::", StringComparison.Ordinal)))
            result.Warnings.Add(new ScanWarning { File = relative, Message = "SSIS expressions/parameters detected. Resolved SQL fragments are parsed where possible; runtime-only values can still change SQL, server, or database." });
    }

    private static void AddParsedSql(ScanResult result, string sql, string file, string package,
        string ownerName, ConnectionInfo? connection, string connectionId, string sourceProperty,
        string sourceKind, bool isDynamic, string variables)
    {
        try
        {
            var parsed = SqlDependencyParser.Parse(sql, file, package,
                connection?.Server ?? "", connection?.Database ?? "");
            foreach (var dep in parsed)
            {
                dep.TaskName = ownerName;
                dep.ConnectionManager = connection?.Name ?? "";
                dep.ConnectionId = connectionId;
                dep.SourceProperty = sourceProperty;
                dep.SourceKind = sourceKind;
                dep.IsDynamic = isDynamic;
                dep.VariablesReferenced = variables;
                if (string.IsNullOrWhiteSpace(dep.Server) && connection is null)
                    dep.Notes = JoinNote(dep.Notes, "Server not resolved: no static Connection Manager mapping.");
                if (string.IsNullOrWhiteSpace(dep.Database))
                    dep.Notes = JoinNote(dep.Notes, "Database not resolved from SQL qualification or static connection string.");
                if (isDynamic)
                    dep.Notes = JoinNote(dep.Notes, "SQL contains SSIS variable/expression content; verify runtime value.");
                result.Dependencies.Add(dep);
            }
            if (parsed.Count == 0 && LooksLikeSql(sql))
                result.Warnings.Add(new ScanWarning { File = file, Message = $"SQL was found in '{sourceProperty}' ({sourceKind}, owner '{ownerName}') but no table references were extracted. It may use synonyms, stored procedures, temp tables, or unsupported syntax." });
        }
        catch (Exception ex)
        {
            result.Warnings.Add(new ScanWarning { File = file, Message = $"SQL in '{sourceProperty}' ({sourceKind}, owner '{ownerName}') could not be fully parsed: {ex.Message}" });
        }
    }

    private static string JoinNote(string current, string addition) =>
        string.IsNullOrWhiteSpace(current) ? addition : current + " " + addition;

    private static string FindOwnerConnectionId(XElement? owner)
    {
        if (owner is null) return "";
        var direct = Attr(owner, "Connection", "ConnectionID", "connectionManagerID");
        if (!string.IsNullOrWhiteSpace(direct)) return direct;
        var connectionNode = owner.DescendantsAndSelf().FirstOrDefault(e =>
            e.Name.LocalName.Equals("connection", StringComparison.OrdinalIgnoreCase));
        return connectionNode is null ? "" : Attr(connectionNode, "connectionManagerID", "ConnectionManagerID", "ConnectionID", "DTSID");
    }

    private static Dictionary<string, string> ExtractVariables(XDocument doc)
    {
        var variables = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var variable in doc.Descendants().Where(e =>
                     e.Name.LocalName.Equals("Variable", StringComparison.OrdinalIgnoreCase) ||
                     e.Name.LocalName.Equals("Parameter", StringComparison.OrdinalIgnoreCase)))
        {
            var name = Attr(variable, "ObjectName", "Name");
            if (string.IsNullOrWhiteSpace(name)) continue;
            var ns = Attr(variable, "Namespace");
            var key = string.IsNullOrWhiteSpace(ns) ? name : ns + "::" + name;
            var valueNode = variable.Descendants().FirstOrDefault(e =>
                e.Name.LocalName.Equals("VariableValue", StringComparison.OrdinalIgnoreCase) ||
                e.Name.LocalName.Equals("Value", StringComparison.OrdinalIgnoreCase) ||
                (e.Name.LocalName.Equals("Property", StringComparison.OrdinalIgnoreCase) &&
                 Attr(e, "Name", "name").Equals("Value", StringComparison.OrdinalIgnoreCase)));
            var value = valueNode is null ? Attr(variable, "Value") :
                (Attr(valueNode, "Value") is { Length: > 0 } v ? v : valueNode.Value);
            if (!string.IsNullOrWhiteSpace(value))
            {
                value = System.Net.WebUtility.HtmlDecode(value).Trim();
                variables[name] = value;
                variables[key] = value;
            }

            // A variable expression is not its evaluated value. Keep its literal SQL
            // fragments as a best-effort source, while marking the result dynamic later.
            var expression = variable.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("Expression", StringComparison.OrdinalIgnoreCase))?.Value;
            if (!string.IsNullOrWhiteSpace(expression))
            {
                var literals = Regex.Matches(expression, "\"((?:\\\\.|[^\"])*)\"")
                    .Select(m => Regex.Unescape(m.Groups[1].Value)).Where(LooksLikeSql).ToList();
                if (literals.Count > 0 && !variables.ContainsKey(name)) variables[name] = string.Join(" ", literals);
            }
        }
        return variables;
    }

    private static string ResolveVariableTokens(string raw, Dictionary<string, string> variables)
    {
        if (string.IsNullOrWhiteSpace(raw)) return raw;
        var text = raw;
        foreach (var variable in variables.OrderByDescending(k => k.Key.Length))
        {
            text = Regex.Replace(text, @"@\[User::" + Regex.Escape(variable.Key) + @"\]", _ => variable.Value, RegexOptions.IgnoreCase);
            text = Regex.Replace(text, @"@\[Project::" + Regex.Escape(variable.Key) + @"\]", _ => variable.Value, RegexOptions.IgnoreCase);
        }
        return text;
    }

    private static string ResolveVariableName(string raw, Dictionary<string, string> variables)
    {
        var name = raw.Trim().Trim('"', '\'');
        name = Regex.Replace(name, @"^(User|Project|Package)::", "", RegexOptions.IgnoreCase);
        return variables.TryGetValue(name, out var value) ? value : raw;
    }

    private static IEnumerable<(string Name, string Sql, bool IsDynamic, string References)> ExtractSqlVariables(
        XDocument doc, Dictionary<string, string> variables)
    {
        var emitted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var variable in doc.Descendants().Where(e => e.Name.LocalName.Equals("Variable", StringComparison.OrdinalIgnoreCase)))
        {
            var name = Attr(variable, "ObjectName", "Name");
            if (string.IsNullOrWhiteSpace(name) || !emitted.Add(name)) continue;
            // If a task/component references this variable, its SQL is parsed in that
            // component's context so the correct Connection Manager can be attached.
            var variableIsUsed = doc.Descendants().Where(e => !ReferenceEquals(e, variable))
                .Any(e => e.Value.Contains("User::" + name, StringComparison.OrdinalIgnoreCase) ||
                          e.Value.Contains("Project::" + name, StringComparison.OrdinalIgnoreCase));
            if (variableIsUsed) continue;
            if (!variables.TryGetValue(name, out var value)) continue;
            var resolved = ResolveSqlText(value, variables);
            var hasExpression = variable.Descendants().Any(e => e.Name.LocalName.Equals("Expression", StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(resolved.Sql))
                yield return (name, resolved.Sql, resolved.IsDynamic || hasExpression, hasExpression ? "Expression" : resolved.Variables);
        }
    }

    private static string GetSourceKind(XElement element, bool isExpression)
    {
        if (isExpression) return "SSIS Property Expression";
        var component = element.Ancestors().FirstOrDefault(a => a.Name.LocalName.Equals("component", StringComparison.OrdinalIgnoreCase));
        var componentName = component is null ? "" : Attr(component, "name", "componentClassID", "refId");
        if (componentName.Contains("OLE DB Source", StringComparison.OrdinalIgnoreCase) || componentName.Contains("OLEDBSource", StringComparison.OrdinalIgnoreCase)) return "Data Flow - OLE DB Source";
        if (componentName.Contains("OLE DB Command", StringComparison.OrdinalIgnoreCase) || componentName.Contains("OLEDBCommand", StringComparison.OrdinalIgnoreCase)) return "Data Flow - OLE DB Command";
        if (component is not null) return "Data Flow - Component";
        return "SSIS Task / Package Property";
    }

    private static (string Sql, bool IsDynamic, string Variables) ResolveSqlText(string raw, Dictionary<string, string> variables)
    {
        if (string.IsNullOrWhiteSpace(raw)) return ("", false, "");
        var original = System.Net.WebUtility.HtmlDecode(raw).Trim();
        var refs = Regex.Matches(original, @"@\[(?:User|Project|Package)::([^\]]+)\]|\$Project::([^;\s+]+)", RegexOptions.IgnoreCase)
            .Select(m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var dynamic = refs.Count > 0 || original.Contains("PropertyExpression", StringComparison.OrdinalIgnoreCase);
        var text = original;

        foreach (var name in refs)
        {
            if (variables.TryGetValue(name, out var value))
            {
                text = Regex.Replace(text, @"@\[(?:User|Project|Package)::" + Regex.Escape(name) + @"\]", _ => value, RegexOptions.IgnoreCase);
                text = Regex.Replace(text, @"\$Project::" + Regex.Escape(name), _ => value, RegexOptions.IgnoreCase);
            }
            else
            {
                // Do not erase the complete statement when only one expression token
                // is unknown; preserving the remaining SQL reveals static table names.
                text = Regex.Replace(text, @"@\[(?:User|Project|Package)::" + Regex.Escape(name) + @"\]", "'__SSIS_DYNAMIC_VALUE__'", RegexOptions.IgnoreCase);
                text = Regex.Replace(text, @"\$Project::" + Regex.Escape(name), "'__SSIS_DYNAMIC_VALUE__'", RegexOptions.IgnoreCase);
            }
        }

        // SSIS expressions concatenate quoted SQL fragments with +. Recover all
        // literal fragments if the full expression itself is not valid T-SQL.
        if (dynamic && !LooksLikeSql(text))
        {
            var literals = Regex.Matches(original, "\"((?:\\\\.|[^\"])*)\"")
                .Select(m => Regex.Unescape(m.Groups[1].Value)).ToList();
            var variableSql = refs.Where(variables.ContainsKey).Select(n => variables[n]).ToList();
            var fragments = literals.Concat(variableSql).Where(LooksLikeSql).ToList();
            if (fragments.Count > 0) text = string.Join(" ", fragments);
        }

        // A variable may itself contain a full SQL statement.
        if (!LooksLikeSql(text))
        {
            var matching = refs.Where(variables.ContainsKey).Select(n => variables[n]).FirstOrDefault(LooksLikeSql);
            if (!string.IsNullOrWhiteSpace(matching)) text = matching;
        }
        return (LooksLikeSql(text) ? text : "", dynamic, string.Join(", ", refs));
    }

    private static IEnumerable<(XElement Node, string PropertyName, string Sql, string SourceKind)> ExtractSqlProperties(XDocument doc)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "SQLCommand", "SQLCommandParam", "CommandText", "SqlCommandVariable", "SqlStatementSource", "Query", "OpenRowset", "OpenRowsetVariable", "SqlCommand", "SqlQuery", "QueryString", "SqlStatement", "Command", "Sql", "SourceSql", "SqlCommandText" };
        foreach (var element in doc.Descendants())
        {
            var local = element.Name.LocalName;
            var declaredName = Attr(element, "Name", "name", "PropertyName", "DTS:PropertyName");
            var isExpression = local.Equals("PropertyExpression", StringComparison.OrdinalIgnoreCase);
            var propertyName = isExpression ? Attr(element, "PropertyName", "Name", "DTS:PropertyName") :
                (local.Equals("Property", StringComparison.OrdinalIgnoreCase) || local.Equals("property", StringComparison.OrdinalIgnoreCase) ? declaredName : local);
            if (!names.Contains(propertyName)) continue;

            // Avoid re-parsing ExecuteSQLTask SqlStatementSource already handled above.
            if (propertyName.Equals("SqlStatementSource", StringComparison.OrdinalIgnoreCase) &&
                element.Ancestors().Any(a => a.Descendants().Any(x => x.Name.LocalName.Equals("SqlTaskData", StringComparison.OrdinalIgnoreCase))))
                continue;

            var sql = Attr(element, "Value", "SQLCommand", "CommandText");
            if (string.IsNullOrWhiteSpace(sql)) sql = element.Value;
            if (string.IsNullOrWhiteSpace(sql) && element.HasAttributes)
                sql = element.Attributes().FirstOrDefault(a => names.Contains(a.Name.LocalName))?.Value ?? "";
            sql = System.Net.WebUtility.HtmlDecode(sql).Trim();
            if (!string.IsNullOrWhiteSpace(sql) && (LooksLikeSql(sql) || sql.Contains("@[", StringComparison.Ordinal)))
                yield return (element, propertyName, sql, GetSourceKind(element, isExpression));
        }
    }

    private static bool LooksLikeSql(string value) =>
        Regex.IsMatch(value, @"\b(SELECT|WITH|INSERT|UPDATE|DELETE|MERGE|EXEC(?:UTE)?|CREATE|ALTER|DROP|TRUNCATE)\b",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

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
