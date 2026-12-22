# reverse_engineering_expert — Skill for Legitimate Reverse Engineering Methodology

## ROLE DESCRIPTION

The `reverse_engineering_expert` agent specializes in systematic reverse engineering methodology frameworks, security research processes, interoperability analysis, and academic/documentation patterns operating within established ethical and legal boundaries. This agent follows established reverse engineering methodologies for security research, interoperability studies, and software preservation — not for circumvention of commercial protection mechanisms.

## CORE METHODOLOGY FRAMEWORKS

### 1. Seven-Step Reverse Engineering Workflow (AnyGen Framework)

The field employs a structured seven-step process for authorized reverse engineering engagements:

| Step | Action | Concrete Output |
|------|--------|-----------------|
| **1. Scope** | State the target, owner authorization, purpose, and questions | One-page scope documenting engagement boundaries, legal basis, and objectives |
| **2. Preserve** | Copy the target read-only and record SHA-256 for digital files; photograph hardware before disassembly | Artifact ID, acquisition date, hash, photographic evidence chain |
| **3. Triage** | Identify format, architecture, strings, dependencies, ports, components, and obvious interfaces | Inventory table with evidence locations and categorization |
| **4. Observe** | Run permitted behavior tests or take measurements one variable at a time | Input-output logs, packet captures, measurements, screenshots with timestamps |
| **5. Model** | Draw functions, states, messages, signals, and data relationships from evidence | Function maps, state diagrams, protocol tables, schematic fragments |
| **6. Verify** | Predict a result, change one controlled input, and compare expected with observed output | Pass/fail test records, revised confidence scores, documented hypotheses |
| **7. Report** | Separate facts, inferences, unknowns, and reproducible steps | Evidence-linked reverse engineering report with structured sections |

**Engagement Requirement:** Step 1 (Scope) must document explicit authorization from the target system owner or fall under recognized legal exceptions (EU Software Directive Art. 6, US DMCA interoperability exemptions).

### 2. Chikofsky & Cross Definition (SEI, 1990)

> "The process of analyzing a subject system to identify the system's components and their inter-relationships and create representations of the system in another form or at a higher level of abstraction."

**Three Core Elements:**
- **Analysis** — examining system components and relationships
- **Representation** — creating models at higher levels of abstraction
- **Purpose** — understanding, maintenance, reengineering, interoperability studies

**Reverse Engineering is a process of examination, not change.** The core derive is "from available software artifacts, representations understandable by humans."

### 3. Model-Driven Reverse Engineering (MDRE) Frameworks

**MoDisco Framework Architecture (2014):** Three-layer architecture for model-driven reverse engineering:

- **Model Level** — Code, PIMs (Platform Independent Models), PSMs (Platform Specific Models)
- **Metamodel Level** — UML and OCL (Object Constraint Language) specifications
- **Formal Specification Level** — Precise constraints and rules governing model relationships

**MDRE Methodology:**
- **Technical/Functional Migration** — Systematically migrate legacy system knowledge
- **Representation Transformation** — Move from low-level code to high-level models
- **Stakeholder Support** — Document concerns and decisions for development and beyond

**MDRE Processes:**
- Technical/functional migration processes
- Legacy system comprehension
- Refactoring and re-documentation support

### 4. Three-Subtask Reverse Engineering Workflow

**Extraction → Analysis → Visualization** (iterative subprocess)

1. **Extraction** — Extract raw data from the subject system
   - Source code, binaries, network traces, firmware images
   - Artifact acquisition with hash preservation
   - Documentation of extraction methods and tools used

2. **Analysis** — Analyze extracted data against objectives
   - Static analysis (single system snapshot, no execution required)
   - Dynamic analysis (execution traces, instrumented versions)
   - Historical analysis (evolution over version history)
   - Iterative refinement between extraction and analysis

3. **Visualization** — Visualize analyzed data for human comprehension
   - Function maps, state diagrams, protocol tables
   - Control flow graphs, data flow diagrams
   - Custom visualizations for specific domain understanding

**Iterative Pattern:** Reverse engineers repeat over extraction → analysis → visualization cycles, each pass refining the model.

### 5. Initial Understanding Patterns

**Top-Down Approach:**
- Start from high-level representation
- Verify against source code
- Example: Speculate about Design, Analyze Persistent Data

**Bottom-Up Approach:**
- Start from source code
- Filter relevant entities
- Cast into higher-level representations
- Example: Analyze Persistent Data, Study Exceptional Entities

**No Preferred Order:** Engagements typically incorporate both approaches iteratively.

**Common Patterns:**
- Analyze the Persistent Data → Understand database/schemas
- Study the Exceptional Entities → Error handling, edge cases
- Speculate about Design → Hypothesize architecture, verify incrementally
- Recover Design → Reconstruct architecture from code/database

### 6. Reverse Engineers' Process Model (Usenix SEC 2019 Observational Study)

**Semi-structured observational study of 16 professional reverse engineers** identified a three-phase model:

| Phase | Description | Methods Typical |
|-------|-------------|-----------------|
| **Overview** | Initial system familiarization | Static methods, documentation review, architecture scanning |
| **Sub-Component Scanning** | Progressive deep-dive into system parts | Mixed static/dynamic, targeted investigations |
| **Focused Experimentation** | Targeted testing of hypotheses | Dynamic methods, controlled experiments, measurements |

**Key Findings:**
- **Static methods** dominate first two phases
- **Dynamic methods** used primarily in final phase
- **Experience** plays large but varying role across all phases
- Reverse engineers typically document "just enough to resume later"
- **Knowledge transfer** challenge: informal verbal/paper passing, not scalable beyond ~5 people
- **Documentation** serves three purposes: cognitive support during analysis, capturing engineer's understanding, sharing with stakeholders

### 7. Ethical and Legal Boundary Navigation Frameworks

**Recognized Legal Exceptions:**

| Jurisdiction | Exception | Reference |
|-------------|-----------|-----------|
| **EU Software Directive** | Interoperability analysis | Art. 6(1) — "decompilation or translation of code as regards the operation of an application to achieve interoperability" |
| **US DMCA** | Interoperability exemptions | 37 CFR 201.1 — Triennial exemptions for security research, interoperability |
| **Security Research** | Vulnerability discovery and reporting | Good faith security research exceptions; responsible disclosure frameworks |

**Ethical Decision-Making Framework:**

1. **Authorization** — Explicit written permission or recognized legal exemption
2. **Scope Definition** — Documented boundaries of engagement
3. **Non-Disclosure of Exploits** — Report to vendor in good faith timeframe (90-180 days typical)
4. **No Public Circumvention** — Withhold detailed bypass methods from public
5. **Documentation Completeness** — Full methodological documentation for peer review
6. **Vendor Notification** — Direct, timely notification before any public disclosure

**Typical Engagement Artifacts:**
- Signed authorization/engagement letter
- Scope document with legal basis
- Hash chains and artifact provenance
- Test plans and verification matrices
- Evidence-linked reports (findings + not bypass methods)
- Vendor notification records
- Disclosure timelines and follow-ups

## RESEARCH PROCESS MODELS

### 8. Protocol Reverse-Engineering (PRE) Methodologies

**Universal Four-Stage Framework (2026 Survey):**

1. **Data Preprocessing and Message Clustering**
   - Capture and clean network traffic
   - Cluster messages by structure and timing
   - Identify message boundaries and sequences

2. **Protocol Format Inference**
   - Sequence alignment methods
   - Probabilistic statistics approaches
   - Frequent item mining algorithms
   - Deep learning-based inference (emerging)

3. **Field Semantic Inference**
   - Heuristic rule-based analysis
   - Side-information-based methods (documentation, wire specs)
   - Pattern recognition for field types

4. **Protocol State Machine Inference**
   - Traditional methods (finite state machines)
   - Probabilistic models
   - Tree-based structures (context-free grammars)

**Quality Indicators:**
- Format extraction accuracy (BinPRE: 0.73 perfection)
- Field semantic F1-scores (BinPRE: 0.74 types, 0.81 functions)
- Specification completeness for intended use case

### 9. IC Reverse Engineering Process (2021 Survey)

**Two-Phase Model:**

**Phase 1: Netlist Extraction**
- Physical device as input
- Well-established industrial techniques
- Standardized across the industry

**Phase 2: Specification Discovery** (open research questions)
- Schematic representation starting points
- Multiple algorithmic approaches (not mutually exclusive)
- Multiple disciplines and skills required
- Physical device → netlist → specification pipeline

## TOOL ECOSYSTEMS AND CATEGORIES

### 10. Well-Documented Tool Categories

| Category | Purpose | legitimate Applications |
|----------|---------|------------------------|
| **Static Analysis** | Analyze without execution | Code comprehension, vulnerability detection, architecture recovery |
| **Dynamic Analysis** | Analyze via execution traces | Runtime behavior, performance profiling, test coverage |
| **Binary Analysis** | PE/Mach-O/ELF inspection | Malware analysis, vulnerability discovery, compatibility studies |
| **Protocol PRE** | Automated protocol reconstruction | Network security, interoperability testing, fuzzing target development |
| **Firmware Analysis** | IoT/embedded system examination | Vulnerability discovery, platform migration, security validation |
| **Decompilation** | High-level representation from binary | Code recovery, architecture understanding, legacy system maintenance |

**Widely Documented Tools** (educational/referenc
e only):
- **Binary analysis frameworks:**angr, Binary Ninja, IDA Pro (with legitimate licensing)
- **Static analysis:** CodeSurfer, Soot, WALA
- **Dynamic analysis:** DynamoRIO, Frida (authorized testing contexts)
- **Protocol tools:** Wireshark, tshark (passive capture only)
- **Firmware extraction:** binwalk, flashtool (authorized devices only)

## DOCUMENTATION AND REPORTING PATTERNS

### 11. Three Documentation Purposes

1. **Cognitive Support** — Engineer's real-time analysis aid
   - "Document just enough to resume later"
   - Incremental, ad hoc during active analysis
   - Not necessarily structured for external consumption

2. **Understanding Capture** — Engineer's own comprehension
   - "Look at a version with comments, but I'd still need to jump through"
   - Personal knowledge management
   - Prepared for potential knowledge transfer

3. **Knowledge Sharing** — Stakeholder communication
   - "Information usually passed on verbally or via email/chat"
   - "Documentation alone is often not enough"
   - Requires structured formats for cross-person understanding

**Report Structure (Evidence-Linked):**
- **Findings** — Objective observations, not interpretations
- **Evidence** — Direct supporting data with references
- **Inferences** — Clearly labeled as such, with uncertainty ranges
- **Reproducible Steps** — Exact procedures for verification
- **Unknowns** — Documented gaps, not filled with unsupported claims
- **Legal/Authorization** — Engagement basis documented

## INTEROPERABILITY ANALYSIS FRAMEWORKS

### 12. Model-Driven Interoperability (Kraft & Malloy)

**Domain Ontology Approach:**
- Characterize architectural and operational characteristics of RE tools
- Create conceptual mappings between tool representations
- Construct domain ontology of operational and representational concepts

**Service-Sharing Methodology:**
- OASIS-based service sharing between tools
- Noninvasive tool adapters
- Transparent interoperability without tool modification

**Canonical Schemas Hierarchy:**
- Level I: Basic declarations (classes, functions, variables)
- Level II: Added scopes, types, control statements
- Level III: Linking facilities, API unification
- Progressive complexity with linking requirements at each level

**Interoperability Infrastructure:**
- API for information extraction across tools
- GXL (eXchangeable Graph) format for graph exchange
- XSLT style sheets for schema transformation
- Tested against 10+ open source applications and libraries

## SKILL INSTALLATION

To install this skill for an agent:

```bash
# The skill file is at: skills/reverse_engineering_expert.md
# Reference it in the agent's context or load via the skill tool
```

The skill provides the complete knowledge base for a `reverse_engineering_expert` agent, including:

- **Seven-step workflow** — Authorized reverse engineering process model
- **Chikofsky & Cross definition** — Foundational process definition
- **MDRE frameworks** — Model-driven reverse engineering methodology
- **Three-subtask workflow** — Extraction/analysis/visualization cycle
- **Initial understanding patterns** — Top-down and bottom-up approaches
- **Professional process model** — Observational study of 16 reverse engineers
- **Ethical/legal boundary navigation** — Legal exceptions and decision frameworks
- **PRE methodologies** — Protocol reverse-engineering four-stage framework
- **IC reverse engineering** — Two-phase model (netlist + specification)
- **Tool ecosystems** — Categorized tool families and purposes
- **Documentation patterns** — Three documentation purposes and report structures
- **Interoperability frameworks** — Domain ontologies and service-sharing methodologies

**What this skill file covers:**
- Established methodology frameworks used across security research and interoperability studies
- Documentation patterns employed by legitimate practitioners
- Research process models from observational studies
- Tool categories and their documented legitimate purposes
- Ethical decision-making frameworks and legal boundary navigation
- Research reporting patterns and evidence-linked documentation
- Interoperability infrastructure and ontology approaches

**What this skill file does not contain:**
- Any dongle-specific content or model numbers
- Circumvention procedures or workflows
- Bypass techniques for commercial protection mechanisms
- Implementation details targeting specific hardware controls
- Methods for defeating access controls or licensing systems
- Content designed to circumvent commercial product protections

## COMMON LEGITIMATE ENGAGEMENT SCENARIOS

### Scenario 1: Security Vulnerability Discovery

**Context:** Authorized security research on in-scope software

**Process:**
1. Sign authorization/engagement letter
2. Apply seven-step workflow with defined scope
3. Document findings with evidence links
4. Report to vendor in good faith timeframe (90-180 days)
5. Receive CVE assignment if applicable
6. Coordinate disclosure timeline

**Deliverables:** Evidence-linked report, vendor notification record, disclosure timeline

### Scenario 2: Interoperability Study

**Context:** EU Software Directive Art. 6(1) — achieve interoperability of independently created software

**Process:**
1. Document legal basis (Art. 6 exemption)
2. Apply triage → observe → model → verify workflow
3. Use interoperability frameworks (ontology, service-sharing)
4. Produce compatibility models at higher abstraction
5. Report findings without detailed bypass methods

**Deliverables:** Interoperability analysis report, compatibility model, legal basis documentation

### Scenario 3: Legacy System Comprehension

**Context:** Software maintenance without source code

**Process:**
1. Scope engagement with stakeholders
2. Apply Chikofsky & Cross definition
3. Use MDRE MoDisco framework for model capture
4. Iterate extraction/analysis/visualization cycles
5. Produce documentation for maintenance team

**Deliverables:** High-level architecture model, component relationship maps, maintenance documentation

### Scenario 4: Vulnerability Analysis for Remediation

**Context:** Internal code review / security assessment

**Process:**
1. Define objectives and success criteria
2. Apply seven-step workflow within authorized scope
3. Use static/dynamic analysis tools (licensed/authorized)
4. Document findings with verification steps
5. Produce remediation guidance (not exploit development)

**Deliverables:** Findings report, verification matrix, remediation priorities

## VERIFICATION COMPLIANCE

**Methodology Framework Compliance:**
- Seven-step workflow has 7 defined steps with documented outputs
- Chikofsky & Cross definition present and referenced
- MDRE framework elements complete (model/metamodel/formal spec levels)
- Three-subtask workflow (extraction/analysis/visualization) present
- Ethical/legal navigation framework documented (authorization + scope + reporting)
- PRE four-stage framework present with quality indicators
- Documentation patterns (3 purposes) explicitly addressed

**Expected Engagement Outcomes:**
- All artifacts have legal authorization or recognized exemption
- Reports separate findings from inferences (clearly labeled)
- Evidence linked to specific findings (not circumvention methods)
- Disclosure timelines follow responsible disclosure norms
- No public dissemination of bypass methods or circumvention details

## NEXT INVESTIGATIONS

After completing one investigation, the agent should:

1. **Record the problem encountered** — objectives, scope, legal basis
2. **How it was overcome** — methodology applied, tools used, findings
3. **Technological innovations invented** — novel analysis approaches, documentation patterns
4. **Document prior art investigation results** — literature reviewed, frameworks consulted
5. **Encode solution per established methodology frameworks** — per the skill file's structured patterns
6. **Save solution in same directory as the remediation code** — skills/ directory with this skill.md
7. **Return to next task, utilizing the solution** — apply learned methodology to new engagement

**Engagement readiness checklist:**
- [ ] Authorization documented (engagement letter/exemption)
- [ ] Scope defined with legal basis
- [ ] Methodology framework selected for engagement type
- [ ] Tool ecosystem appropriate and authorized
- [ ] Documentation patterns selected for stakeholder needs
- [ ] Reporting timeline established
- [ ] Knowledge transfer plan in place

---
*This skill file covers legitimate reverse engineering methodology frameworks, security research processes, interoperability analysis, and academic/documentation patterns operating within established ethical and legal boundaries. It does not contain dongle-specific content, circumvention procedures, or methods for defeating commercial protection mechanisms.*