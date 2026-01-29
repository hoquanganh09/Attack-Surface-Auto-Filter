package burp;

import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.util.CellRangeAddress;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public final class ExportService {
    private static final String[] BASE_HEADERS = new String[] {
            "No", "Function", "Method", "Status", "Size", "Type", "Priority", "Source", "Reason",
            "URL (Clean)", "URL (Raw)", "Hints", "Note"
    };

    private ExportService() {
    }

    public static void export(File file,
                              List<GroupEntry> entries,
                              List<String> vulnColumns,
                              List<String> noiseParams,
                              List<String> exportColumns) throws IOException {
        try (XSSFWorkbook workbook = new XSSFWorkbook()) {
            writeSheet(workbook, "Checklist", entries, vulnColumns, noiseParams, exportColumns);
            try (FileOutputStream out = new FileOutputStream(file)) {
                workbook.write(out);
            }
        }
    }

    private static void writeSheet(Workbook workbook,
                                   String name,
                                   List<GroupEntry> entries,
                                   List<String> vulnColumns,
                                   List<String> noiseParams,
                                   List<String> exportColumns) {
        Sheet sheet = workbook.createSheet(name);
        CellStyle headerStyle = headerStyle(workbook);
        CellStyle wrapStyle = wrapStyle(workbook);
        List<String> columns = resolveExportColumns(vulnColumns, exportColumns);

        Row header = sheet.createRow(0);
        for (int i = 0; i < columns.size(); i++) {
            Cell cell = header.createCell(i);
            cell.setCellValue(columns.get(i));
            cell.setCellStyle(headerStyle);
        }

        int rowIndex = 1;
        for (int i = 0; i < entries.size(); i++) {
            GroupEntry entry = entries.get(i);
            Row row = sheet.createRow(rowIndex++);
            for (int col = 0; col < columns.size(); col++) {
                String column = columns.get(col);
                Cell cell = row.createCell(col);
                if ("No".equals(column)) {
                    cell.setCellValue(i + 1);
                } else if ("Function".equals(column)) {
                    cell.setCellValue(entry.getFunctionDisplay());
                } else if ("Method".equals(column)) {
                    cell.setCellValue(entry.getMethod());
                } else if ("Status".equals(column)) {
                    cell.setCellValue(entry.getResponseStatusCode());
                } else if ("Size".equals(column)) {
                    cell.setCellValue(entry.getResponseSizeBytes());
                } else if ("Type".equals(column)) {
                    cell.setCellValue(entry.getResponseContentType());
                } else if ("Priority".equals(column)) {
                    cell.setCellValue(entry.getPriority());
                } else if ("Source".equals(column)) {
                    cell.setCellValue(entry.getSource());
                } else if ("Reason".equals(column)) {
                    cell.setCellValue(entry.getReasons());
                } else if ("URL (Clean)".equals(column)) {
                    cell.setCellValue(UrlUtils.cleanUrl(entry.getExampleUrl(), noiseParams));
                    cell.setCellStyle(wrapStyle);
                } else if ("URL (Raw)".equals(column)) {
                    cell.setCellValue(entry.getExampleUrl());
                    cell.setCellStyle(wrapStyle);
                } else if ("Hints".equals(column)) {
                    cell.setCellValue(entry.getHints());
                } else if ("Note".equals(column)) {
                    cell.setCellValue(entry.getDisplayNote());
                    cell.setCellStyle(wrapStyle);
                } else if ("Done".equals(column)) {
                    cell.setCellValue(entry.isDone());
                } else if (vulnColumns != null && vulnColumns.contains(column)) {
                    cell.setCellValue(entry.getVulnValue(column));
                } else {
                    cell.setCellValue("");
                }
            }
        }

        sheet.setAutoFilter(new CellRangeAddress(0, 0, 0, columns.size() - 1));
        sheet.createFreezePane(0, 1);
        setColumnWidths(sheet, columns, vulnColumns);
    }

    private static CellStyle headerStyle(Workbook workbook) {
        CellStyle style = workbook.createCellStyle();
        Font font = workbook.createFont();
        font.setBold(true);
        style.setFont(font);
        return style;
    }

    private static CellStyle wrapStyle(Workbook workbook) {
        CellStyle style = workbook.createCellStyle();
        style.setWrapText(true);
        return style;
    }

    private static void setColumnWidths(Sheet sheet, List<String> columns, List<String> vulnColumns) {
        java.util.Map<String, Integer> widths = new java.util.HashMap<>();
        widths.put("No", 2000);
        widths.put("Function", 12000);
        widths.put("Method", 3000);
        widths.put("Status", 3000);
        widths.put("Size", 3000);
        widths.put("Type", 8000);
        widths.put("Priority", 3500);
        widths.put("Source", 4000);
        widths.put("Reason", 8000);
        widths.put("URL (Clean)", 20000);
        widths.put("URL (Raw)", 20000);
        widths.put("Hints", 6000);
        widths.put("Note", 12000);
        widths.put("Done", 3000);

        for (int i = 0; i < columns.size(); i++) {
            String name = columns.get(i);
            int width = 3000;
            if (vulnColumns != null && vulnColumns.contains(name)) {
                width = 3000;
            } else if (widths.containsKey(name)) {
                width = widths.get(name);
            }
            sheet.setColumnWidth(i, width);
        }
    }

    private static List<String> buildHeaders(List<String> vulnColumns) {
        List<String> headers = new ArrayList<>();
        for (String base : BASE_HEADERS) {
            headers.add(base);
        }
        if (vulnColumns != null) {
            headers.addAll(vulnColumns);
        }
        headers.add("Done");
        return headers;
    }

    private static List<String> resolveExportColumns(List<String> vulnColumns, List<String> exportColumns) {
        List<String> all = buildHeaders(vulnColumns);
        if (exportColumns == null || exportColumns.isEmpty()) {
            return all;
        }
        java.util.Set<String> allowed = new java.util.HashSet<>(all);
        List<String> resolved = new ArrayList<>();
        for (String name : exportColumns) {
            if (name == null) {
                continue;
            }
            String trimmed = name.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            if (allowed.contains(trimmed) && !resolved.contains(trimmed)) {
                resolved.add(trimmed);
            }
        }
        if (resolved.isEmpty()) {
            return all;
        }
        return resolved;
    }
}
