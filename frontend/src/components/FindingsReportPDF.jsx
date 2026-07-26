import {
  Document, Page, Text, View, StyleSheet,
} from '@react-pdf/renderer';
import { SEVERITY_COLORS, STATUS_COLORS } from '../utils/constants';

const styles = StyleSheet.create({
  page: {
    fontFamily:      'Helvetica',
    backgroundColor: '#ffffff',
    padding:         40,
    fontSize:        10,
    color:           '#1e293b',
  },

  // ── Header ──────────────────────────────
  header: {
    borderBottomWidth: 2,
    borderBottomColor: '#6366f1',
    borderBottomStyle: 'solid',
    paddingBottom:     14,
    marginBottom:      20,
  },
  headerTitleRow: {
    flexDirection: 'row',
    alignItems:    'center',
    marginBottom:  4,
    gap:           8,
  },
  headerAccent: {
    width:        4,
    height:       26,
    backgroundColor: '#6366f1',
    borderRadius: 2,
    marginRight:  8,
  },
  headerTitle: {
    fontSize:   20,
    fontFamily: 'Helvetica-Bold',
    color:      '#6366f1',
  },
  headerSub: {
    fontSize:    10,
    color:       '#64748b',
    marginTop:   3,
  },

  // ── Summary Cards Row ────────────────────
  summaryRow: {
    flexDirection: 'row',
    gap:           10,
    marginBottom:  20,
  },
  summaryCard: {
    flex:            1,
    backgroundColor: '#f8fafc',
    borderWidth:     1,
    borderColor:     '#e2e8f0',
    borderStyle:     'solid',
    borderRadius:    6,
    padding:         10,
    alignItems:      'center',
  },
  summaryValue: {
    fontSize:     18,
    fontFamily:   'Helvetica-Bold',
    marginBottom: 2,
  },
  summaryLabel: {
    fontSize:      8,
    color:         '#64748b',
    textTransform: 'uppercase',
  },

  // ── Section Title ──────────────────────────────
  sectionTitleRow: {
    flexDirection:   'row',
    alignItems:      'center',
    marginBottom:    8,
    marginTop:       16,
    paddingBottom:   4,
    borderBottomWidth: 1,
    borderBottomColor: '#e2e8f0',
    borderBottomStyle: 'solid',
    gap:             6,
  },
  sectionDot: {
    width:        8,
    height:       8,
    borderRadius: 4,
  },
  sectionTitleText: {
    fontSize:   12,
    fontFamily: 'Helvetica-Bold',
  },

  // ── Table ────────────────────────────────
  table: {
    width:        '100%',
    marginBottom: 12,
  },
  tableHeader: {
    flexDirection:   'row',
    backgroundColor: '#f1f5f9',
    borderRadius:    4,
    padding:         '6 8',
    marginBottom:    2,
  },
  tableRow: {
    flexDirection:    'row',
    padding:          '6 8',
    borderBottomWidth: 1,
    borderBottomColor: '#f1f5f9',
    borderBottomStyle: 'solid',
  },
  tableRowAlt: {
    backgroundColor: '#f8fafc',
  },
  colResource: { width: '22%' },
  colProvider: { width: '12%' },
  colCategory: { width: '15%' },
  colIssue:    { width: '31%' },
  colSeverity: { width: '11%' },
  colStatus:   { width: '9%'  },
  thText: {
    fontSize:      8,
    fontFamily:    'Helvetica-Bold',
    color:         '#64748b',
    textTransform: 'uppercase',
  },
  tdText: {
    fontSize: 8,
    color:    '#334155',
  },

  // ── Badge ────────────────────────────────
  badge: {
    borderRadius:  10,
    padding:       '2 6',
    alignSelf:     'flex-start',
  },

  // ── Footer ───────────────────────────────
  footer: {
    position:        'absolute',
    bottom:          24,
    left:            40,
    right:           40,
    flexDirection:   'row',
    justifyContent:  'space-between',
    borderTopWidth:  1,
    borderTopColor:  '#e2e8f0',
    borderTopStyle:  'solid',
    paddingTop:      8,
  },
  footerText: {
    fontSize: 8,
    color:    '#94a3b8',
  },
});

// ── Colored badge — NO emoji, pure styled box ────────────────────
const ColorBadge = ({ label, colorMap }) => {
  const bg  = (colorMap[label] || '#64748b') + '22';
  const col = colorMap[label] || '#64748b';
  return (
    <View style={[styles.badge, { backgroundColor: bg }]}>
      <Text style={{ color: col, fontSize: 7, fontFamily: 'Helvetica-Bold' }}>{label}</Text>
    </View>
  );
};

// ── Section heading with colored dot instead of emoji ────────────
const SectionTitle = ({ label, color }) => (
  <View style={styles.sectionTitleRow}>
    <View style={[styles.sectionDot, { backgroundColor: color }]} />
    <Text style={[styles.sectionTitleText, { color }]}>{label}</Text>
  </View>
);

// ── Main PDF Document ────────────────────────────────────────────
const FindingsReportPDF = ({ findings = [], scanId = '', generatedBy = 'system' }) => {
  const now        = new Date().toLocaleString();
  const total      = findings.length;
  const critical   = findings.filter((f) => f.severity === 'CRITICAL').length;
  const high       = findings.filter((f) => f.severity === 'HIGH').length;
  const open       = findings.filter((f) => f.status  === 'OPEN').length;
  const awsCount   = findings.filter((f) => f.provider === 'AWS').length;
  const azureCount = findings.filter((f) => f.provider === 'AZURE').length;

  const criticalFindings = findings.filter((f) => f.severity === 'CRITICAL');
  const highFindings     = findings.filter((f) => f.severity === 'HIGH');
  const otherFindings    = findings.filter((f) => !['CRITICAL', 'HIGH'].includes(f.severity));

  const FindingsTable = ({ data }) => (
    <View style={styles.table}>
      <View style={styles.tableHeader}>
        <View style={styles.colResource}><Text style={styles.thText}>Resource</Text></View>
        <View style={styles.colProvider}><Text style={styles.thText}>Provider</Text></View>
        <View style={styles.colCategory}><Text style={styles.thText}>Category</Text></View>
        <View style={styles.colIssue}>   <Text style={styles.thText}>Issue</Text></View>
        <View style={styles.colSeverity}><Text style={styles.thText}>Severity</Text></View>
        <View style={styles.colStatus}>  <Text style={styles.thText}>Status</Text></View>
      </View>
      {data.map((f, i) => (
        <View key={i} style={[styles.tableRow, i % 2 === 1 && styles.tableRowAlt]}>
          <View style={styles.colResource}>
            <Text style={[styles.tdText, { fontFamily: 'Courier' }]}>
              {(f.resource_name || f.resource_id || '-').slice(0, 24)}
            </Text>
          </View>
          <View style={styles.colProvider}>
            <Text style={styles.tdText}>{f.provider}</Text>
          </View>
          <View style={styles.colCategory}>
            <Text style={styles.tdText}>{f.category}</Text>
          </View>
          <View style={styles.colIssue}>
            <Text style={styles.tdText}>{(f.issue || '-').slice(0, 80)}</Text>
          </View>
          <View style={styles.colSeverity}>
            <ColorBadge label={f.severity} colorMap={SEVERITY_COLORS} />
          </View>
          <View style={styles.colStatus}>
            <ColorBadge label={f.status || 'OPEN'} colorMap={STATUS_COLORS} />
          </View>
        </View>
      ))}
    </View>
  );

  return (
    <Document
      title="Multi-Cloud Misconfiguration Report"
      author="Multi-Cloud MDS — IIUI FYP"
      subject={`Scan ID: ${scanId}`}
    >
      <Page size="A4" orientation="landscape" style={styles.page}>

        {/* ── Report Header ── */}
        <View style={styles.header}>
          <View style={styles.headerTitleRow}>
            <View style={styles.headerAccent} />
            <Text style={styles.headerTitle}>
              Multi-Cloud Misconfiguration Report
            </Text>
          </View>
          <Text style={styles.headerSub}>
            Generated: {now}   |   Scan ID: {scanId || 'N/A'}   |   By: {generatedBy}
          </Text>
          <Text style={styles.headerSub}>
            IIUI FYP 2025-26  |  Abdul Baseer & Attaullah
          </Text>
        </View>

        {/* ── Summary Cards ── */}
        <View style={styles.summaryRow}>
          {[
            { label: 'Total Findings', value: total,      color: '#6366f1' },
            { label: 'Critical',       value: critical,   color: '#ef4444' },
            { label: 'High',           value: high,       color: '#f97316' },
            { label: 'Open Issues',    value: open,       color: '#eab308' },
            { label: 'AWS',            value: awsCount,   color: '#ff9900' },
            { label: 'Azure',          value: azureCount, color: '#0072ce' },
          ].map((s) => (
            <View key={s.label} style={styles.summaryCard}>
              <Text style={[styles.summaryValue, { color: s.color }]}>{s.value}</Text>
              <Text style={styles.summaryLabel}>{s.label}</Text>
            </View>
          ))}
        </View>

        {/* ── Critical Findings ── */}
        {criticalFindings.length > 0 && (
          <>
            <SectionTitle
              label={`Critical Findings (${criticalFindings.length})`}
              color="#ef4444"
            />
            <FindingsTable data={criticalFindings} />
          </>
        )}

        {/* ── High Findings ── */}
        {highFindings.length > 0 && (
          <>
            <SectionTitle
              label={`High Findings (${highFindings.length})`}
              color="#f97316"
            />
            <FindingsTable data={highFindings} />
          </>
        )}

        {/* ── Other Findings ── */}
        {otherFindings.length > 0 && (
          <>
            <SectionTitle
              label={`Medium / Low / Info Findings (${otherFindings.length})`}
              color="#64748b"
            />
            <FindingsTable data={otherFindings} />
          </>
        )}

        {/* ── Footer ── */}
        <View style={styles.footer} fixed>
          <Text style={styles.footerText}>
            Multi-Cloud MDS — Confidential Security Report
          </Text>
          <Text
            style={styles.footerText}
            render={({ pageNumber, totalPages }) =>
              `Page ${pageNumber} of ${totalPages}`
            }
          />
        </View>

      </Page>
    </Document>
  );
};

export default FindingsReportPDF;
