import { describe, expect, it } from 'vitest';
import { createDraft, DEMO_SAMPLES } from './model';
import { convertValue, detectFormat, extractFields, inferConsistentCsvColumnCount, inspectCsvColumnShapes, preview, splitEvents, summarizeCsvColumnShapes } from './parser';

describe('safe, version-neutral browser preview', () => {
  it('detects known sample formats and declines unknowns', () => {
    expect(detectFormat('{"action":"allow"}').format).toBe('json');
    expect(detectFormat('action=allow ip=198.51.100.10').format).toBe('kv');
    expect(detectFormat('<34>1 2026-10-12T00:00:00Z host app 123 ID47 - msg').format).toBe('syslog_rfc5424');
    expect(detectFormat('one,two,three').format).toBe('csv');
    expect(detectFormat('freeform event').format).toBe('unknown');
  });

  it('keeps pair-like text inside a quoted TAB cell out of KV detection', () => {
    const row = 'flow-a\t443\t"메모\tobserved_socket=9443"';
    expect(detectFormat(row).format).toBe('csv');
    expect(extractFields(row, 'csv', {...createDraft(), csvColumns:'flow,port,note',csvDelimiter:'\t'}).fields).toEqual({flow:'flow-a',port:'443',note:'메모\tobserved_socket=9443'});
    expect(detectFormat('first=1\tsecond=2\tnote="other\tport=9443"').format).toBe('kv');
    expect(detectFormat('flow-a\t443\t"메모\tobserved_socket=9443"junk').format).not.toBe('csv');
  });

  it('retains physical line numbers while rejecting blank events', () => {
    expect(splitEvents('one\n\n  two\r\n')).toEqual([
      { raw: 'one', line: 1 }, { raw: '  two', line: 3 },
    ]);
  });

  it('parses JSON and quoted KV without turning malformed JSON into success', () => {
    const draft = createDraft();
    expect(extractFields('{"ok":true,"port":443}', 'json', draft).fields).toEqual({ ok: true, port: 443 });
    expect(extractFields('host="demo system" action=deny', 'kv', draft).fields).toEqual({ host: 'demo system', action: 'deny' });
    expect(extractFields('{"missing":', 'json', draft).errors).toContain('Invalid JSON object');
  });

  it('parses escaped CSV with explicit column schema and rejects truncated rows', () => {
    const draft = { ...createDraft(), csvColumns: 'action,message' };
    expect(extractFields('deny,"test, quoted ""value"""', 'csv', draft).fields)
      .toEqual({ action: 'deny', message: 'test, quoted "value"' });
    expect(extractFields('deny', 'csv', draft).errors[0]).toContain('column count mismatch');
  });


  it('accepts bounded field-edge whitespace before and after quoted CSV cells', () => {
    const draft = { ...createDraft(), csvColumns: 'id,action,detail', csvDelimiter: ',' as const };
    expect(extractFields(' 1 , "allow" , "quoted, detail" ', 'csv', draft))
      .toEqual({ fields: { id: '1', action: 'allow', detail: 'quoted, detail' }, errors: [] });
    expect(inferConsistentCsvColumnCount(
      '"1", "allow", "quoted, detail"\n"2", "deny", "other, detail"', ','
    )).toBe(3);
  });

  it('parses semicolon-delimited CSV with quoted separators and retains declared column order', () => {
    const draft = { ...createDraft(), csvColumns: 'action,detail,dst_port', csvDelimiter: ';' as const };
    const result = extractFields('deny;"semi;quoted";443', 'csv', draft);
    expect(result).toEqual({ fields: { action: 'deny', detail: 'semi;quoted', dst_port: '443' }, errors: [] });
  });

  it('parses TAB-delimited CSV using the same declarative mapping contract', () => {
    const draft = { ...createDraft(), csvColumns: 'action,src_ip,dst_port', csvDelimiter: '\t' as const };
    expect(extractFields('deny\t198.51.100.10\t443', 'csv', draft).fields)
      .toEqual({ action: 'deny', src_ip: '198.51.100.10', dst_port: '443' });
  });

  it('infers only a consistent CSV column count without inventing field semantics', () => {
    expect(inferConsistentCsvColumnCount('a,b,,d\n1,2,,4', ',')).toBe(4);
    expect(inferConsistentCsvColumnCount('a,b\n1,2,3', ',')).toBeNull();
    expect(inferConsistentCsvColumnCount('a,"unterminated\n1,2', ',')).toBeNull();
    expect(inferConsistentCsvColumnCount('single\nvalue', ',')).toBeNull();
    expect(summarizeCsvColumnShapes('a,b\n1,2,3\n4,5', ',')).toEqual([
      {columnCount:2,eventNumbers:[1,3]},
      {columnCount:3,eventNumbers:[2]},
    ]);
    const wide=Array.from({length:120},(_,index)=>String(index)).join(',');
    expect(summarizeCsvColumnShapes(wide, ',')).toEqual([
      {columnCount:120,eventNumbers:[1]},
    ]);
    expect(inferConsistentCsvColumnCount(wide, ',')).toBeNull();
    expect(inspectCsvColumnShapes('a,b\n1,"unterminated\n4,5', ',')).toEqual({
      groups:[{columnCount:2,eventNumbers:[1,3]}],
      invalidEventNumbers:[2],
    });
  });

  it('does not misclassify Cisco ASA/FTD message bodies as browser CSV or KV', () => {
    const asa='Jun 08 2020 12:59:57: %ASA-4-313009: Denied invalid ICMP code 9, for Inside:10.0.0.1/8795 to identity:10.0.0.2/0, ICMP id 295, ICMP type 8';
    const asaKv='Apr 17 2020 14:15:07 edge01 : %ASA-3-313008: Denied IPv6-ICMP type=134, code=0 from fe80::1 on interface ISP1';
    const ftd='<140>Feb 02 2025 14:02:35: %FTD-4-106103: access-list TEST denied tcp outside/192.0.2.1(51950) -> inside/198.51.100.2(443)';
    for(const raw of [asa,asaKv,ftd]){
      expect(detectFormat(raw)).toMatchObject({format:'unknown',
        reason:'Cisco ASA/FTD message requires the local Multi-Pass source engine'});
    }
  });

  it('does not misclassify BSD repeated-message prose with commas as CSV', () => {
    const raw='Nov 30 00:21:57 SNMP_TRAP_LINK_DOWN message repeated [7368]: ngelit: ifIndex 4197, ifAdminStatus ons, ifOperStatus unknown, ifName lo3193';
    expect(detectFormat(raw)).toMatchObject({format:'unknown',
      reason:'BSD repeated-message text requires the local Multi-Pass source engine'});
  });

  it('fails closed on unsupported CSV delimiters or malformed quoted cells', () => {
    const bad = { ...createDraft(), csvColumns: 'action,detail', csvDelimiter: '|' as unknown as ',' };
    expect(extractFields('deny|message', 'csv', bad).errors.length).toBeGreaterThan(0);
    const csv = { ...createDraft(), csvColumns: 'action,detail', csvDelimiter: ',' as const };
    expect(extractFields('deny,"bad"suffix', 'csv', csv).errors.length).toBeGreaterThan(0);
    expect(extractFields('deny,"unterminated', 'csv', csv).errors.length).toBeGreaterThan(0);
  });

  it('parses the declared RFC5424 header subset, not arbitrary syslog variants', () => {
    const draft = createDraft();
    const result = extractFields('<34>1 2026-10-12T00:00:00Z host app 123 ID47 - logged in', 'syslog', draft);
    expect(result.fields).toMatchObject({ syslog_priority: 34, host: 'host', message: 'logged in' });
    expect(extractFields('<34>Oct 11 host syslog', 'syslog', draft).errors.length).toBe(1);
  });

  it('can extract named-group regex while rejecting suspicious constructs', () => {
    const draft = { ...createDraft(), pattern: '^action=(?<action>\\w+)$' };
    expect(extractFields('action=allow', 'regex', draft).fields).toEqual({ action: 'allow' });
    expect(extractFields('other value', 'regex', draft).errors).toContain('Expression did not match this event');
    expect(extractFields('aaaa', 'regex', { ...draft, pattern: '(?<x>(a+)+)$' }).errors[0]).toMatch(/unsupported/);
  });

  it('enforces IP, port, timestamp, booleans and strict integers', () => {
    expect(convertValue('198.51.100.11', 'ip').value).toBe('198.51.100.11');
    expect(convertValue('999.1.1.1', 'ip').error).toBeTruthy();
    expect(convertValue('65536', 'port').error).toBeTruthy();
    expect(convertValue('22', 'port').value).toBe(22);
    expect(convertValue('1.5', 'integer').error).toBeTruthy();
    expect(convertValue('FALSE', 'boolean').value).toBe(false);
    expect(convertValue('2026-10-12T00:00:00', 'timestamp').error).toBeTruthy();
    expect(convertValue('2026-10-12T00:00:00+09:00', 'timestamp').value).toBe('2026-10-11T15:00:00.000Z');
  });

  it('reports exact coverage and source fields not silently dropped', () => {
    const suite = preview(DEMO_SAMPLES, createDraft());
    expect(suite.counts).toEqual({ total: 3, matched: 3, extracted: 3, normalized: 2, failures: 1, warnings: 2 });
    expect(suite.events[0].unmapped).toContain('device');
    expect(suite.events[2].diagnostics.filter((x) => x.code === 'TYPE_ERROR')).toHaveLength(2);
    expect(suite.nativeFluentdVerified).toBe(false);
    expect(suite.stellarExportVerified).toBe(false);
  });

  it('shows missing mappings, collisions and bad target field names', () => {
    const draft = createDraft();
    const suite = preview('{"action":"allow","src_ip":"198.51.100.2","dst_port":80}', {
      ...draft,
      mappings: [...draft.mappings, { id: 'dupe', source: 'action', target: 'custom.action', type: 'string' }],
      guided:{...draft.guided!,groups:{...draft.guided!.groups,dupe:'top_fields'}},
    });
    expect(suite.events[0].diagnostics.some((x) => x.code === 'TARGET_COLLISION')).toBe(true);
    expect(suite.events[0].normalizedOk).toBe(false);
    expect(preview('{"action":"allow"}', { ...draft, mappings: [] }).counts.normalized).toBe(0);
    expect(preview('{"action":"allow"}', { ...draft, mappings: [{ id: 'x', source: 'action', target: 'bad target', type: 'string' }] }).counts.failures).toBe(1);
  });

  it('never claims a zero-event suite or oversized dataset is verified', () => {
    const empty = preview('  \n', createDraft());
    expect(empty.counts).toEqual({ total: 0, matched: 0, extracted: 0, normalized: 0, failures: 0, warnings: 0 });
    expect(empty.nativeFluentdVerified).toBe(false);
    const tooLarge = preview('x'.repeat(65537), createDraft());
    expect(tooLarge.events[0].diagnostics[0].code).toBe('DATASET_TOO_LARGE');
    expect(tooLarge.counts.failures).toBe(1);
  });
});


describe('logical event boundary modes', () => {
  it('groups pretty multiline JSON by blank separators with physical line provenance', () => {
    const sample = '{\r\n  "action":"allow",\r\n  "src_ip":"198.51.100.12",\r\n  "dst_port":443\r\n}\r\n\r\n{"action":"deny","src_ip":"203.0.113.5","dst_port":22}';
    const records = splitEvents(sample, 'blank-line');
    expect(records).toHaveLength(2);
    expect(records.map((event) => event.line)).toEqual([1, 7]);
    expect(records[0].raw).toContain('\n  "action":"allow"');
    const draft = createDraft();
    draft.format = 'json';
    draft.guided = { ...draft.guided!, eventBoundary: 'blank-line' };
    const result = preview(sample, draft);
    expect(result.counts.total).toBe(2);
    expect(result.counts.extracted).toBe(2);
    expect(result.counts.normalized).toBe(2);
    expect(result.events[0].trace[0].detail).toContain('physical line 1');
    expect(result.events[1].trace[0].detail).toContain('physical line 7');
    expect(result.nativeFluentdVerified).toBe(false);
  });

  it('keeps legacy single-line behavior as the unchanged default', () => {
    const sample = 'action=allow\nsrc_ip=198.51.100.10\n\n  action=deny';
    expect(splitEvents(sample).map((event) => event.line)).toEqual([1, 2, 4]);
    expect(splitEvents(sample, 'single-line')).toEqual(splitEvents(sample));
    expect(splitEvents(sample, 'blank-line').map((event) => event.line)).toEqual([1, 4]);
    expect(splitEvents(sample, 'blank-line')[0].raw).toContain('\n');
  });

  it('reports truncation based on logical events instead of physical lines', () => {
    const draft = createDraft();
    draft.format = 'json';
    draft.guided = { ...draft.guided!, eventBoundary: 'blank-line' };
    const small = ['{\n  "action": "allow"\n}', '{"action":"deny"}'].join('\n\n');
    expect(preview(small, draft).counts.total).toBe(2);
    const large = Array.from({ length: 501 }, () => '{"action":"allow"}').join('\n\n');
    const limited = preview(large, draft);
    expect(limited.counts.total).toBe(500);
    expect(limited.events.at(-1)?.diagnostics.some((x) => x.code === 'EVENT_LIMIT')).toBe(true);
    expect(limited.events.at(-1)?.status).toBe('warning');
  });

  it('accepts realistic long security events while preserving the 64 KiB dataset limit', () => {
    const draft = createDraft();
    draft.format = 'json';
    draft.guided = { ...draft.guided!, eventBoundary: 'blank-line' };
    const realisticEdR = ['{', ' '.repeat(10_000) + '"action":"allow"', '}'].join('\n');
    // The default 8192-byte receiver cannot accept this wire record even
    // when the overall 64KiB browser dataset is valid.
    const defaultRejected=preview(realisticEdR,draft);
    expect(defaultRejected.counts.failures).toBe(1);
    expect(defaultRejected.events[0]?.diagnostics.some(x=>x.code==='MESSAGE_LIMIT')).toBe(true);
    draft.guided!.receiver.messageLimit=16384;
    const accepted = preview(realisticEdR, draft);
    expect(accepted.counts.failures).toBe(0);
    expect(accepted.events[0].diagnostics.some((x) => x.code === 'LINE_TOO_LONG')).toBe(false);

    const overDatasetLimit = '{"payload":"' + 'x'.repeat(65_536) + '"}';
    const rejected = preview(overDatasetLimit, draft);
    expect(rejected.counts.failures).toBe(1);
    expect(rejected.events[0].diagnostics.some((x) => x.code === 'DATASET_TOO_LARGE')).toBe(true);
  });
});
