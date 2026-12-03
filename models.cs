namespace SSISDependencyScanner;

public sealed class Dependency
{
    public string Server { get; set; } = "";
    public string Database { get; set; } = "";
    public string Schema { get; set; } = "";
    public string ObjectName { get; set; } = "";
    public string ObjectType { get; set; } = "TABLE/VIEW";
    public string Operation { get; set; } = "REFERENCE";
    public string Package { get; set; } = "";
    public string TaskName { get; set; } = "";
    public string ConnectionManager { get; set; } = "";
    public string ConnectionId { get; set; } = "";
    public string SourceProperty { get; set; } = "";
    public string SourceKind { get; set; } = "";
    public string VariablesReferenced { get; set; } = "";
    public bool IsDynamic { get; set; }
    public string SourceFile { get; set; } = "";
    public int Line { get; set; }
    public string Confidence { get; set; } = "MEDIUM";
    public string Notes { get; set; } = "";

    public string QualifiedName =>
        string.Join(".", new[] { Database, Schema, ObjectName }.Where(x => !string.IsNullOrWhiteSpace(x)));
}

public sealed class ConnectionInfo
{
    public string Package { get; set; } = "";
    public string Name { get; set; } = "";
    public string Id { get; set; } = "";
    public string Server { get; set; } = "";
    public string Database { get; set; } = "";
    public string Provider { get; set; } = "";
    public string SourceFile { get; set; } = "";
    public string SafeConnectionString { get; set; } = "";
}

public sealed class ScanWarning
{
    public string Severity { get; set; } = "WARNING";
    public string File { get; set; } = "";
    public string Message { get; set; } = "";
}

public sealed class ScanResult
{
    public List<Dependency> Dependencies { get; } = [];
    public List<ConnectionInfo> Connections { get; } = [];
    public List<ScanWarning> Warnings { get; } = [];
    public List<string> Packages { get; } = [];
    public Dictionary<string, string> ProjectParameters { get; } = new(StringComparer.OrdinalIgnoreCase);
    public int FilesScanned { get; set; }
}
