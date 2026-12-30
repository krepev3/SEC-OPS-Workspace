"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const {catalog, components, compare, debianCompare} = require("../cve-lookup.js");

const proof = {name: "Publisher", url: "https://publisher.example/advisory", fetchedAt: "2026-12-12T09:00:00Z", stale: false};
const row = (values = {}) => ({name: "Vendor · OS", kind: "Operating system / firmware", role: "affected", status: "Affected", version: "≥ 7.4.0, ≤ 7.4.2", platforms: [], notes: ["Version scheme: semver"], sources: [proof], ...values});
const data = (rows, values = {}) => ({cve: "CVE-2024-21762", recordStatus: "PUBLISHED", insights: {components: rows, notes: []}, ...values});
const check = (rows, version, values = {}, selection = {}) => {
  const input = data(rows, values), groups = catalog(input), group = groups[0];
  return compare(input, {product: group?.id, component: components(group)[0]?.id, version, ...selection}, groups);
};

test("inclusive/exclusive bounds and numeric component ordering", () => {
  assert.equal(check([row()], "7.4.0").state, "affected");
  assert.equal(check([row()], "7.4.2").state, "affected");
  assert.equal(check([row()], "7.4.3").state, "outside");
  assert.equal(check([row({version: "> 7.4.0, < 7.4.10"})], "7.4.9").state, "affected");
  assert.equal(check([row({version: "> 7.4.0, < 7.4.10"})], "7.4.10").state, "outside");
  assert.equal(check([row({version: "> 7.4.0, < 7.4.10"})], "7.4.0").state, "outside");
});
test("partial versions, package suffixes, wildcards and unsupported expressions stay unknown", () => {
  for (const version of ["7.4", "7.4.2-ubuntu1", "7.4.*", "KB1234567", "<script>", "7.4.2.1"]) assert.equal(check([row()], version).state, "unknown", version);
  for (const version of ["*", "7.*", "Version range not specified", ">= 7.4.0 < 7.4.3"]) assert.equal(check([row({version})], "7.4.2").state, "unknown", version);
});
test("Windows build shorthand is expanded only against explicit Windows NT ranges", () => {
  const windows = row({name: "Microsoft · Windows 11 Version 23H2", version: "≥ 10.0.22631.0, < 10.0.22631.3155", notes: ["Version scheme: custom"]});
  assert.equal(check([windows], "22631.3007").state, "affected");
  assert.match(check([windows], "22631.3007").entries[0].message, /10\.0\.22631\.3007/);
  assert.equal(check([windows], "22631.3155").state, "outside");
  assert.equal(check([windows], "22631").state, "unknown");
  assert.equal(check([windows], "23H2").state, "unknown");
  assert.equal(check([row({name: "Microsoft · Windows 11", version: "23h2", notes: []})], "23h2").state, "unknown");
  assert.equal(check([row({name: "Microsoft · Windows Server 2019", version: "1809", notes: []})], "1809").state, "unknown");
  assert.equal(check([row({...windows, name: "Microsoft · Office"})], "22631.3007").state, "unknown");
});
test("release/platform selection is exact and required for scoped source rows", () => {
  const rows = [row({platforms: ["x64-based Systems"]}), row({platforms: ["ARM64-based Systems"], version: "≥ 8.0.0, ≤ 8.0.2"})];
  assert.equal(check(rows, "7.4.2").state, "unknown");
  assert.equal(check(rows, "7.4.2", {}, {scope: "x64-based Systems"}).state, "affected");
  assert.equal(check(rows, "7.4.2", {}, {scope: "ARM64-based Systems"}).state, "outside");
  assert.equal(check(rows, "7.4.2", {}, {scope: "Different architecture"}).state, "unknown");
});
test("custom/git ordering and CNA status changes are not flattened into ranges", () => {
  assert.equal(check([row({notes: ["Version scheme: custom"]})], "7.4.2").state, "unknown");
  assert.equal(check([row({notes: ["Version scheme: git"]})], "7.4.2").state, "unknown");
  assert.equal(check([row({notes: ["Status changes within this range: 7.4.1 → unaffected"]})], "7.4.2").state, "unknown");
  assert.equal(check([row({version: "abcdef123", notes: ["Version scheme: git"]})], "abcdef123").state, "affected");
  assert.equal(check([row({version: "all", notes: ["Version scheme: custom"]})], "all").state, "unknown");
});
test("combined configurations and hosting context do not assert OS exposure", () => {
  assert.equal(check([row({notes: ["NVD applicability rule: AND / OR"]})], "7.4.2").state, "conditional");
  assert.equal(check([row({role: "context", status: "Configuration context only"})], "7.4.2").state, "unknown");
});
test("stale evidence, missing source proof, rejected and unmapped products never confirm a match", () => {
  assert.equal(check([row({sources: [{...proof, stale: true}]})], "7.4.2").state, "stale");
  assert.equal(check([row({sources: []})], "7.4.2").state, "unknown");
  assert.equal(check([row()], "7.4.2", {recordStatus: "REJECTED"}).state, "unknown");
  assert.deepEqual(catalog(data([row()], {recordStatus: "REJECTED"})), []);
  assert.equal(compare(data([row()]), {product: "__other__", version: "7.4.2"}).state, "unknown");
});
test("contradictory fresh source statuses are surfaced", () => {
  assert.equal(check([row(), row({role: "unaffected", status: "unaffected"})], "7.4.2").state, "conflict");
  assert.equal(check([row({fixed: "7.4.2"})], "7.4.2").state, "conflict");
});
test("unparsed additional rules prevent an all-ranges-excluded conclusion", () => {
  assert.equal(check([row(), row({version: "custom range"})], "7.4.3").state, "unknown");
});
test("Debian ordering handles epochs, revisions, tilde, letters, missing revisions and large integers", () => {
  for (const [left, right, order] of [["1.0~rc1-1", "1.0-1", -1], ["1:1.0-1", "2.0-1", 1], ["2.15.0-0ubuntu0.20.04.1", "2.15.0-0ubuntu0.20.04.2", -1], ["1.0", "1.0-0", 0], ["1.0-1+b1", "1.0-1", 1], ["1.0-01", "1.0-1", 0], ["1.0a", "1.0+", -1], ["99999999999999999999:1", "99999999999999999998:9", 1]]) {
    assert.equal(debianCompare(left,right), order, left + " vs " + right);
    assert.equal(debianCompare(right,left), -order || 0);
  }
  for (const value of ["not-a-version", "1.0-", "-1.0", "1.0 (build)", "1.0/1"]) assert.equal(debianCompare(value,"1.0"), null, value);
});
const distro = (platform, values = {}) => row({name: "linux", package: "linux", kind: "Distribution package", ecosystem: "Debian / APT", platforms: [platform], role: "unaffected", status: "Fixed in 6.8.0-51.52", fixed: "6.8.0-51.52", version: "Release-specific status; version range not supplied", notes: [], ...values});
test("distribution, release and package scope stay separate", () => {
  const input=data([distro("Ubuntu · 24.04 LTS noble"), distro("Ubuntu · 22.04 LTS jammy", {fixed:"5.15.0-91.101"})]);
  const groups=catalog(input);
  assert.equal(groups.length,2);
  const noble=groups.find((group)=>group.label.includes("24.04"));
  const selection={product:noble.id,component:components(noble)[0].id,version:"6.8.0-51.52"};
  assert.equal(compare(input,selection).state,"reference");
  assert.equal(compare(input,{...selection,version:"6.8.0-50.51"}).state,"below_fix");
  assert.equal(compare(input,{...selection,version:"6.8.0-52.53"}).state,"reference");
});
test("Debian release package versions are compared only as exact reported fixed builds", () => {
  const item=distro("Debian · bookworm, trixie",{fixed:"",version:"6.1.100-1 (release package version)",status:"fixed"});
  const input=data([item]);assert.equal(catalog(input).length,2);
  assert.equal(check([item],"6.1.100-1").state,"reference");
  assert.equal(check([item],"6.1.101-1").state,"unknown");
  assert.equal(check([item],"6.1.99-1").state,"unknown");
});
test("RPM builds are not ordered with Debian or upstream numeric rules", () => {
  const item=distro("Red Hat Enterprise Linux 9",{ecosystem:"RPM",fixed:"1:5.14.0-427.18.1.el9_4"});
  assert.equal(check([item],"1:5.14.0-427.18.1.el9_4").state,"reference");
  assert.equal(check([item],"1:5.14.0-427.18.2.el9_4").state,"unknown");
});
test("release-only not-affected status is distinguished from installed-build evidence", () => {
  const item=distro("Ubuntu · 24.04 LTS noble",{fixed:"",status:"Not affected"});
  const result=check([item],"1.0-1");assert.equal(result.state,"status");
  assert.match(result.description,/no installed-build rule/i);
});
test("package identities preserve case while OS display case can merge", () => {
  const input=data([row({name:"vendor · os"}),row({name:"Vendor · OS"}),row({name:"Example/pkg",package:"Example/pkg",kind:"Software package"}),row({name:"example/pkg",package:"example/pkg",kind:"Software package"})]);
  const groups=catalog(input);assert.equal(groups.length,3);assert.equal(groups[0].label,"Vendor · OS");
});
