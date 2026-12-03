using ClosedXML.Excel;

namespace SSISDependencyScanner;

public static class ExcelReportWriter
{
    public static void Write(ScanResult data, string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        using var wb = new XLWorkbook();

        var summary = wb.Worksheets.Add("Summary");
        summary.Cell(1, 1).Value = "SSIS Dependency Inventory";
        summary.Cell(3, 1).Value = "Files scanned"; summary.Cell(3, 2).Value = data.FilesScanned;
        summary.Cell(4, 1).Value = "Packages"; summary.Cell(4, 2).Value = data.Packages.Distinct().Count();
        summary.Cell(5, 1).Value = "Dependencies"; summary.Cell(5, 2).Value = data.Dependencies.Count;
        summary.Cell(6, 1).Value = "Connections"; summary.Cell(6, 2).Value = data.Connections.Count;
        summary.Cell(7, 1).Value = "Warnings"; summary.Cell(7, 2).Value = data.Warnings.Count;
        summary.Cell(8, 1).Value = "Dynamic dependencies"; summary.Cell(8, 2).Value = data.Dependencies.Count(d => d.IsDynamic);
        summary.Columns().AdjustToContents();

        var deps = wb.Worksheets.Add("Dependencies");
        WriteTable(deps, new[] { "Server", "Database", "Schema", "Object", "Object Type", "Operation", "Package", "Task Name", "Connection Manager", "Connection DTSID", "Source Property", "Source Kind", "Variables Referenced", "Is Dynamic", "Source File", "Line", "Confidence", "Notes" },
            data.Dependencies.Select(d => new object?[] { d.Server, d.Database, d.Schema, d.ObjectName, d.ObjectType, d.Operation, d.Package, d.TaskName, d.ConnectionManager, d.ConnectionId, d.SourceProperty, d.SourceKind, d.VariablesReferenced, d.IsDynamic, d.SourceFile, d.Line, d.Confidence, d.Notes }));

        var conns = wb.Worksheets.Add("Connections");
        WriteTable(conns, new[] { "Package", "Name", "DTSID", "Server", "Database", "Provider", "Source File", "Safe Connection String" },
            data.Connections.Select(c => new object?[] { c.Package, c.Name, c.Id, c.Server, c.Database, c.Provider, c.SourceFile, c.SafeConnectionString }));

        var packages = wb.Worksheets.Add("Packages");
        WriteTable(packages, new[] { "Package" }, data.Packages.Distinct().Select(p => new object?[] { p }));

        var warnings = wb.Worksheets.Add("Unresolved");
        WriteTable(warnings, new[] { "Severity", "File", "Message" }, data.Warnings.Select(w => new object?[] { w.Severity, w.File, w.Message }));

        foreach (var ws in wb.Worksheets)
        {
            ws.Row(1).Style.Font.Bold = true;
            ws.SheetView.FreezeRows(1);
            ws.Columns().AdjustToContents(5, 60);
            if (ws.RangeUsed() is not null) ws.RangeUsed()!.SetAutoFilter();
        }
        wb.SaveAs(path);
    }

    private static void WriteTable(IXLWorksheet ws, string[] headers, IEnumerable<object?[]> rows)
    {
        for (int c = 0; c < headers.Length; c++) ws.Cell(1, c + 1).Value = headers[c];
        int r = 2;
        foreach (var row in rows)
        {
            for (int c = 0; c < row.Length; c++) ws.Cell(r, c + 1).Value = XLCellValue.FromObject(row[c]);
            r++;
        }
    }
}
