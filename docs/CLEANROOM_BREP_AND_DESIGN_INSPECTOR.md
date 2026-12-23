# Arquitectura Clean-Room del Pilar #1 de CAD-AI: Representación Nativa B-Rep / Feature-Tree + Design Inspector Determinista en `Decimal`

> **Aviso Obligatorio:** This tool assists a human reviewer. It does not determine compliance.

---

## 1. Marco Legal Clean-Room, Aislamiento de Licencias y Principio Zero-Math-in-LLM

Este documento define una **reconstrucción funcional estrictamente clean-room** del Pilar #1 de un asistente de ingeniería CAD-AI (capacidades equivalentes a inspección de diseño, comprensión de geometría B-Rep y verificación de tolerancias/GD&T) destinada al repositorio independiente `evidence-benchmarks` (objetivo de compatibilidad desde `v0.5.1 f6f1e46` hasta `v0.7.0+`, estrictamente desacoplado de `evidence-layer`).

### 1.1 Frontera Clean-Room y Propiedad Intelectual
- **Fuentes permitidas exclusivamente:** literatura científica pública revisada por pares y preprints abiertos (UV-Net, BRepNet, SolidGen, DeepCAD, BrepGen, AutoBrep, NURBGen, CADOps-Net, BRepGAT, GC-CAD, HG-CAD, BenchCAD, ArtiCAD), normas abiertas/públicas de metrología e intercambio geométrico (ASME Y14.5-2018, ISO GPS / ISO 1101:2017, STEP AP242 / ISO 10303-242, ISO 80000-3, NIST SP 811) y herramientas open-source permisivas.
- **Prohibiciones absolutas:** descompilación o ingeniería inversa de software propietario (incluyendo Leo AI o kernels comerciales), violación de Terms of Service, copia de pesos/código de terceros o inclusión de modelos CAD/datos confidenciales o sujetos a ITAR/EAR.
- **Aislamiento de licencias open-source:**
  - **Núcleo del Design Inspector (`src/evidence_benchmarks/cad_design_inspector.py`):** licencia Apache-2.0, **cero dependencias externas** (solo biblioteca estándar Python 3.12 + `decimal.Decimal`), cero `float`, cero imports `evidence_*`.
  - **Capa de modelado paramétrico programático:** `CadQuery` / `build123d` (Apache-2.0) y análisis de grafos topológicos con `NetworkX` (BSD-3-Clause).
  - **Kernel B-Rep externo (`OpenCASCADE Technology / OCCT`, LGPL-2.1, o `pythonOCC`, LGPL-3.0):** ejecutado **estrictamente en un subproceso o microservicio aislado** (intercambio JSON/STEP por stdin/stdout o IPC), de modo que el inspector determinista en Apache-2.0 nunca enlaza estáticamente bibliotecas LGPL y mantiene trazabilidad criptográfica (RFC-8785 JCS SHA-256) entre la extracción geométrica y el veredicto numérico.

### 1.2 Principio Arquitectónico: Zero-Math-in-LLM
Los Modelos Multimodales Grandes (LMMs) y los modelos geométricos neuronales sobre B-Rep sobresalen en **percepción topológica, clasificación de features de mecanizado, mapeo semántico de PMI y generación de código paramétrico** [cite: 1977(2362), 1965(2306)], pero son fundamentalmente no deterministas y propensos a errores numéricos silenciosos (confusión radio vs. diámetro $2\times$ en posición verdadera, omisión del desplazamiento de media en tolerancias asimétricas, confusión `in`/`mm` de factor $25.4\times$, o colisiones dimensionales ISO 80000 `rad` vs. `sr`).

Por ello, la arquitectura separa tajantemente **dos planos**:
1. **Plano Perceptual / Semántico (LMM / GNN B-Rep):** lee geometría nativa STEP AP242 + árbol de operaciones, propone correspondencias de caras, reconoce features y traduce especificaciones a contratos estructurados JSON (con todos los valores como cadenas decimales exactas).
2. **Plano Verificador Determinista (Motor Puro `Decimal`):** ejecuta toda la aritmética física, metrología GD&T, pilas de tolerancias, chequeos de colisión, reglas DFM aeroespaciales y validación topológica en `decimal.Decimal(prec=34, rounding=ROUND_HALF_EVEN)`, sellando entradas y salidas con SHA-256 canónico (JCS) y emitiendo el veredicto auditable para el revisor humano (CVE / ingeniero de diseño).

```mermaid
%% caption: Figure 1: Clean-room hybrid architecture separating untrusted STEP/PMI ingestion and neural B-Rep perception from the isolated LGPL geometry worker and the pure-Decimal Apache-2.0 deterministic Design Inspector.
flowchart LR
    A["STEP AP242 / B-Rep + Feature Tree"] --> B["Isolated OCCT / build123d Worker (LGPL/Apache Subprocess)"]
    B --> C["Attributed B-Rep Graph (UV-Grid + Surface Types + PMI JSON)"]
    B --> D["Deterministic Geometry Extracts (Euler V/E/F, AABB, BRepExtrema, PMI Strings)"]
    C --> E["Neural B-Rep / LMM Layer (UV-Net / BRepNet / CADOps-Net / CadQuery LLM)"]
    E --> F["Structured Inspection Request (Zero-Float Decimal Strings + ISQ Units)"]
    D --> F
    F --> G["PMI Security Gate & ISO 80000 ISQ Unit Firewall"]
    G --> H["Pure-Decimal Design Inspector (Apache-2.0, prec=34)"]
    H --> I["Tolerance Stackup (WC / RSS / Thermal)"]
    H --> J["GD&T Verifier (MMC / LMC / VC / DRF)"]
    H --> K["Clash / Clearance & Aero DFM (e/D, Wall, Fillet)"]
    H --> L["B-Rep Topology & Feature-Tree DAG Gate"]
    I & J & K & L --> M["JCS SHA-256 Provenance Report -> Human Reviewer"]
```

---

## 2. Cómo Funcionan los LMMs Modernos sobre Geometría Nativa B-Rep

A diferencia de las nubes de puntos, mallas triangulares (`.stl`/`.obj`) o vóxeles —que destruyen la curvatura exacta, los ejes analíticos de cilindros/conos y las relaciones de adyacencia exactas— los modelos modernos de aprendizaje profundo geométrico operan **directamente sobre la Representación de Frontera (B-Rep)** [cite: 1974(2353), 1979(2367)].

### 2.1 Grafo de Adyacencia Atribuido B-Rep (Attributed Face-Adjacency Graph)
Un sólido B-Rep válido sigue una jerarquía topológica estricta:
`Solid -> Shell -> Face -> Loop/Wire (outer + inner loops) -> Coedge (Half-Edge) -> Edge -> Vertex`,
regida para sólidos cerrados manifold por la fórmula generalizada de Euler-Poincaré:

$$V - E + F = 2(S - G) + L_{\text{inner}}$$

donde $V$ es el número de vértices, $E$ aristas, $F$ caras, $S$ shells cerrados, $G$ género topológico (número de pasantes/asas) y $L_{\text{inner}}$ el número de lazos interiores (*inner loops* en caras con taladros o cajeras).

Sobre esta topología, la literatura científica pública define tres familias complementarias de representación neural:

1. **UV-Net y familias basadas en rejillas UV + GNN:** UV-Net modela la topología B-Rep como un grafo de adyacencia de caras $G = (V, E)$, donde cada nodo $v \in V$ representa una cara B-Rep y cada arista $e \in E$ codifica la conectividad entre caras vecinas a través de pares *half-edge / twin-half-edge* [cite: 1974(2351), 1975(2354)]. Para codificar geometría heterogénea sin perder parametrización, UV-Net discretiza el dominio paramétrico $(u,v)$ de cada cara en una rejilla 2D regular (almacenando coordenadas 3D absolutas $\mathbf{p}(u,v)$, normales unitarias $\mathbf{n}(u,v)$ y máscara de recorte/visibilidad) y el dominio $u \in [u_{\min}, u_{\max}]$ de cada curva de arista en una rejilla 1D regular de paso $\delta u = (u_{\max}-u_{\min})/(M-1)$ con coordenadas 3D y vectores tangentes unitarios [cite: 1974(2355), 1975(2363), 1979(2364)]. Una CNN 2D procesa caras, una CNN 1D procesa aristas y una GNN propaga mensajes sobre $G(V, E)$, superando consistentemente a nubes de puntos, vóxeles y mallas en tareas supervisadas y auto-supervisadas [cite: 1975(2352), 1974(2353)]. Extensiones como **GC-CAD** añaden MLPs para atributos analíticos/de producto concatenados con los embeddings CNN y aprendizaje contrastivo de grafos (GCL) sin etiquetas [cite: 1977(2357), 1978(2359,2365)], mientras **HG-CAD** apila embeddings UV-Net de pieza dentro de un grafo jerárquico de ensamblaje con GraphSAGE, demostrando que la geometría aislada sin topología resulta insuficiente para clasificación y recomendación de materiales [cite: 1981(2372,2373,2374)].
2. **BRepNet y convoluciones topológicas sobre *co-edges*:** en lugar de promediar indiscriminadamente todos los vecinos de una cara, BRepNet define núcleos convolucionales directamente sobre *co-edges* orientados utilizando caminatas topológicas (*topological walks*) definidas mediante matrices de adyacencia `next`, `previous` y `mate` (gemela) [cite: 1979(2367,2369), 1980(2370)]. Esto preserva la orientación intrínseca (izquierda/derecha, concavidad/convexidad de aristas) sin necesidad de teselación previa [cite: 1979(2367)], y permite *transfer learning* congelando el backbone BRepNet y entrenando cabezales ligeros de segmentación 1D [cite: 1980(2366,2418)]. De manera afín, **BRepGAT** combina MPNN y mecanismos de atención de grafos (GAT) para segmentar caras pertenecientes a features de mecanizado [cite: 1979(2416)].
3. **Modelos generativos B-Rep directos y basados en código/NURBS:**
   - **Superficies analíticas y NURBS:** en un B-Rep industrial las caras se clasifican en primitivas analíticas (`Plane`, `Cylinder`, `Cone`, `Sphere`, `Torus`) —críticas para metrología GD&T porque definen ejes, diámetros y planos de datum exactos— y superficies libres **NURBS** (B-splines racionales no uniformes definidas por puntos de control, pesos, vectores de nodos y grados $p, q$). **NURBGen** demuestra que un LLM ajustado puede generar directamente secuencias de caras NURBS y primitivas analíticas (líneas, círculos, elipses, Bézier, B-splines) convertibles a B-Rep editable con mayor fidelidad geométrica que enfoques limitados a extrusión [cite: 1830(2305,2296,2317)].
   - **Síntesis directa B-Rep (SolidGen, BrepGen, AutoBrep, BR-DF, CMT, BrepARG):** **SolidGen** sintetiza B-Reps de forma autorregresiva con Transformers y *pointer networks* de dos niveles (vértices $\to$ aristas $\to$ caras) sin requerir historial de operaciones, aunque limitado por restricciones prismáticas [cite: 1991(2399,2400), 1993(2403)]. **BrepGen** formula la generación B-Rep como difusión latente estructurada en árbol con cuatro denoisers Transformer DDPM, logrando 99.8 % Novel, 99.7 % Unique y 62.9 % Valid en DeepCAD (frente a 46.1 % Valid de DeepCAD y 60.3 % de SolidGen) y 48.2 % Valid en ABC [cite: 1992(2404), 1994(2405,2407)]. **AutoBrep** sustituye el VAE de difusión por un Deep Compression Autoencoder que comprime rejillas de cara $32\times 32\times 3$ a $2\times 2\times 4$ y de arista $32\times 3$ a $2\times 4$, logrando un acelerador de inferencia de $2\times$–$5\times$ en un único Transformer autorregresivo [cite: 1997(2409,2410)]. No obstante, los generadores secuenciales top-down sufren acumulación de error que produce lazos rotos o caras inválidas [cite: 1996(2408)]; enfoques recientes mitigan esto con cascadas *edges-then-surfaces* (**CMT**, $+22.96\ \%$ tasa Valid [cite: 1999(2415)]), tokenización holística (**BrepARG** [cite: 1995(2406,2412)]) o funciones de distancia volumétricas por cara (**BR-DF**, 100 % de éxito en B-Rep facetados [cite: 1998(2413,2414)]).

| Familia / Modelo | Representación Nativa | Arquitectura Núcleo | Fortalezas Clave | Limitaciones Documentadas |
| :--- | :--- | :--- | :--- | :--- |
| **UV-Net** (2021) [cite: 1974(2351,2355)] | Grafo de adyacencia de caras + rejillas UV 2D/1D | CNN 2D/1D + GNN | Unifica curvas/superficies analíticas y libres; supera mallas/vóxeles [cite: 1974(2353)] | Muestreo UV uniforme puede sub-muestrear acuerdos pequeños |
| **BRepNet** (2021) [cite: 1979(2367), 1980(2370)] | Co-edges orientados + matrices `next`/`prev`/`mate` | Convolución por caminatas topológicas | Opera directo en B-Rep sin teselación; transferible vía backbone congelado [cite: 1980(2366)] | Requiere topología manifold limpia y consistente |
| **CADOps-Net** (2022) [cite: 1976(2356,2361)] | Caras, aristas y co-edges vinculados a historial | Backbone BRepNet + cabezales conjuntos | Segmenta tipo y paso de operación CAD y recupera sketches [cite: 1976(2358)] | Dificultad en operaciones solapadas o features destruidas por booleanas |
| **DeepCAD / Text2CAD** (2021–2024) [cite: 1825(2310), 1827(2311)] | Secuencia de comandos `sketch` + `extrude` | Transformer Autoencoder / Seq2Seq | 178k modelos; mapeo texto-a-CAD multinivel L0–L3 [cite: 1825(2310), 1827(2311)] | Cobertura limitada de fillets, chamfers, sweeps y lofts [cite: 1825(2314)] |
| **SolidGen** (2022) [cite: 1991(2400), 1993(2403)] | Vértices $\to$ aristas $\to$ caras B-Rep | Transformer + *pointer networks* 2 niveles | Síntesis B-Rep directa sin supervisión de historial [cite: 1991(2400)] | Restricciones prismáticas; 60.3 % Valid en DeepCAD [cite: 1993(2403), 1994(2407)] |
| **BrepGen / AutoBrep** (2024–2025) [cite: 1994(2405), 1997(2409)] | Latentes UV comprimidos en árbol / secuencia | Difusión DDPM (4 denoisers) / Autoregresivo | 62.9 % Valid (BrepGen); compresión $2\times 2\times 4$ y $2\times$–$5\times$ speedup (AutoBrep) [cite: 1994(2407), 1997(2410)] | Acumulación de error topológico secuencial en lazos [cite: 1996(2408)] |
| **NURBGen** (2025) [cite: 1830(2305,2296)] | Caras NURBS + primitivas analíticas | LLM fine-tuned texto $\to$ NURBS | Geometría libre editable directamente convertible a B-Rep [cite: 1830(2305)] | Requiere cierre topológico y validación manifold posterior |
| **CadQuery LLMs (Text-to-CadQuery / BenchCAD / ArtiCAD)** (2025–2026) [cite: 1965(2320), 1893(2298), 1832(2059)] | Código Python paramétrico (`CadQuery`) + frames $SE(3)$ | LLM + SFT / RL con recompensa geométrica | Ejecutable en OCCT; 106 familias industriales y 43 normas (BenchCAD); ~92 % IoU en DeepCAD [cite: 1965(2306,2321)] | Inestabilidad de referencias topológicas mitigada abstrayendo interfaces en $SE(3)$ [cite: 1893(2298)] |

### 2.2 STEP AP242 PMI Semántico vs. de Presentación y Dualidad ASME Y14.5 / ISO GPS
El estándar **STEP AP242 (ISO 10303-242, Managed Model Based 3D Engineering)** incorpora dos capas distintas de Información de Producto y Manufactura (PMI) [cite: 1989(2382)]:
- **PMI de presentación (*Graphical Presentation*):** polilíneas 3D y texto teselado destinado únicamente a visualización humana; no es verificable algorítmicamente sin OCR/parsing frágil.
- **PMI semántico (*Semantic Representation*):** entidades estructuradas vinculadas directamente a caras topológicas B-Rep (`dimensional_size`, `dimensional_location`, `geometric_tolerance`, `datum_feature`, `datum_system`, `plus_minus_tolerance`, `modified_geometric_tolerance`), que permiten la verificación automatizada de requisitos de diseño y la planificación de inspección [cite: 1989(2375,2380)].

El inspector clean-room incorpora tres guardias críticos documentados en la literatura sobre STEP AP242 y estándares GD&T:
1. **Diferencia normativa ASME Y14.5-2018 vs. ISO GPS (ISO 1101:2017 / ISO 8015):** aunque ambos estándares definen requisitos idénticos para tolerancias de orientación sobre superficies planas integrales [cite: 1971(2345,2385)], divergen en sus principios por defecto. **ASME Y14.5-2018 aplica por defecto el Principio de Envolvente (Rule #1)** (el límite de tamaño MMC acota automáticamente la desviación de forma), mientras que **ISO GPS aplica el Principio de Independencia (ISO 8015)** (cada tolerancia se verifica independientemente salvo modificador explícito `(E)`), lo que produce una varianza Worst-Case mayor en análisis bajo ISO respecto a ASME [cite: 1968(2388,2395,2398)]. Asimismo, divergen en la evaluación de ejes derivados (línea mediana vs. tamaño de dos puntos), tolerancias compuestas frente a modificador `><` de solo orientación en ISO, y en el retiro de `concentricity` en ASME Y14.5-2018 [cite: 1971(2376,2379,2381,2386,2391)]. Como los sistemas CAD actuales no traducen automáticamente las indicaciones al conmutar de estándar [cite: 1971(2396)], el inspector exige declarar explícitamente el estándar (`ASME_Y14_5_2018` vs. `ISO_1101_2017`).
2. **Vacío de features de mecanizado en STEP AP242 Ed. 1:** la primera edición de STEP AP242 carecía de cobertura completa de features de mecanizado [cite: 1990(2377)], motivando capas semánticas/ontológicas (OntoSTEP) y modelos de reconocimiento sobre B-Rep (BRepGAT / CADOps-Net) para recuperar cajeras, taladros y acuerdos [cite: 1990(2384), 1976(2356), 1979(2416)].
3. **Firewall de seguridad sobre strings PMI:** los comentarios y anotaciones STEP AP242 son **entrada no confiable** susceptible a ataques de *prompt-injection smuggling* (e.g., notas ocultas que ordenan a un agente LLM marcar una pieza defectuosa como `PASS`). Nuestro inspector aplica una puerta determinista de saneamiento léxico antes de cualquier procesamiento.

---

## 3. Extracción de Feature Tree, Operaciones Paramétricas y Detección de Fallos Topológicos

### 3.1 Taxonomía de Operaciones Paramétricas y Reconstrucción desde B-Rep Mudo
Un árbol paramétrico nativo (*Feature Tree*) es un **Grafo Acíclico Dirigido (DAG)** de operaciones ordenadas cronológicamente:
- **Primitivas de generación:** `sketch` (perfil 2D cerrado con restricciones geométricas/dimensionales en plano `(origin, normal, x_axis)` [cite: 1831(2309)]), `extrude` (aditivo/sustractivo), `revolve`, `sweep`, `loft`.
- **Operaciones de ingeniería y detallado:** `hole` (pasante, ciego, avellanado, roscado), `pocket`, `fillet` (acuerdo de radio constante/variable), `chamfer`, `shell`, `pattern` (lineal, circular, simetría), `boolean` (unión, diferencia, intersección) y `datum` (planos/ejes de referencia).

Cuando el artefacto de entrada es un **B-Rep mudo** (STEP sin historial paramétrico), el pipeline clean-room combina:
1. **Reconocimiento analítico-topológico determinista (OCCT / NetworkX):** detección de cilindros cóncavos coaxiales (taladros), cadenas de caras toroidales/cilíndricas tangentes entre caras base (fillets), planos inclinados a $45^\circ$ (chamfers) y lazos interiores planos con paredes perpendiculares (pockets).
2. **Segmentación neuronal de historial (CADOps-Net / BRepGAT / HistCAD):** asigna a cada cara $f \in V$ una tupla `(op_type, op_step)` mediante backbone BRepNet [cite: 1976(2356,2361)], aplica diferencia simétrica de primitivas para reconstruir contornos limpios sin aristas duplicadas [cite: 1829(2316)] y utiliza frames locales rígidos $SE(3)$ en interfaces de ensamblaje para inmunizarse frente al *Topological Naming Problem* (cambio de índices de caras/aristas tras regenerar un sólido) [cite: 1893(2298)].

### 3.2 Detección Determinista de Fallos Topológicos y de Regeneración
Antes de evaluar cualquier tolerancia o regla DFM, el inspector valida invariantes topológicos y estructurales del B-Rep (extraídos por OCCT `BRepCheck_Analyzer` / `ShapeAnalysis` en el worker externo y auditados por `validate_brep_topology` en `cad_design_inspector.py`):

| Clase de Defecto | Condición Determinista Verificada | Código Canónico del Inspector | Riesgo de Ingeniería / CAE |
| :--- | :--- | :--- | :--- |
| **Topología no-manifold** | Arista compartida por $> 2$ caras o vértice pinch | `BREP_NON_MANIFOLD_TOPOLOGY` | Falla en mallado tetraédrico y booleanas |
| **Shell abierto (aristas libres)** | Arista incidente en exactamente 1 cara (`free_boundary_edges > 0`) | `BREP_OPEN_SHELL_FREE_EDGES` | Sólido no estanco; volumen indefinido |
| **Auto-intersección de caras** | Intersección no topológica entre caras del mismo sólido | `BREP_SELF_INTERSECTING_FACES` | Corrupción de normales y contacto falso |
| **Volumen nulo o invertido** | $V_{\text{signed}} \le 0\ \text{mm}^3$ (normales hacia adentro) | `BREP_INVERTED_OR_ZERO_VOLUME` | Inversión de rigidez / masa negativa en FEM |
| **Violación Euler-Poincaré** | $V - E + F \ne 2(S - G) + L_{\text{inner}}$ en sólido cerrado | `BREP_EULER_POINCARE_VIOLATION` | Inconsistencia de grafo de fronteras |
| **Ciclo / padre huérfano en Feature Tree** | Ciclo dirigido (DFS 3-colores) o referencia a nodo ausente / regeneración fallida | `FEATURE_TREE_CYCLE_DETECTED`, `FEATURE_TREE_DANGLING_PARENT`, `FEATURE_TREE_REGEN_FAILED` | Bloqueo de reconstrucción paramétrica |

---

## 4. Motor Determinista Puro `Decimal` del Design Inspector

Toda la matemática del prototipo `src/evidence_benchmarks/cad_design_inspector.py` se ejecuta en un contexto aislado `decimal.Context(prec=34, rounding=ROUND_HALF_EVEN)` con rechazo estricto (AST y runtime) de `float`, `bool`, `NaN` e `Infinity`.

### 4.1 Guardia Dimensional y Semántica ISQ (ISO 80000 / NIST SP 811)
Cada magnitud física porta su unidad explícita asociada a un vector de exponentes SI `(L, M, T, I, Theta, N, J)` y a su **Kind-of-Quantity (KoQ)** según ISO 80000:
- **Bloqueo de colisión `rad` vs. `sr` (`ISQ_KOQ_RAD_VS_SR_COLLISION`):** tanto el radián (`rad`, `plane_angle`) como el estereorradián (`sr`, `solid_angle`) tienen dimensión SI `(0,0,0,0,0,0,0)`. Un comprobador basado únicamente en exponentes SI los confunde silenciosamente; el inspector rechaza la colisión a nivel de KoQ. Igual separación rige entre par (`N*m`, `torque`) y energía (`J`, `energy`), y entre tensión (`MPa`/`psi`, `stress`) y densidad de energía (`J/m^3`, `energy_density`).
- **Bloqueo de swap `in`/`mm` (`UNIT_SWAP_IN_MM_MISMATCH`):** cuando un paquete declara unidad imperial (`in`) dentro de un flujo métrico (`mm`) sin bandera explícita de conversión (`allow_unit_conversion=False`), el inspector bloquea el factor catastrófico $25.4\times$. Cuando la conversión está autorizada, aplica el factor exacto NIST SP 811 `Decimal("25.4")` mm/in.

### 4.2 Pilas de Tolerancias Worst-Case y RSS en `Decimal`
Para una cadena unidimensional de $n$ contribuyentes $(n_i, t_i^+, t_i^-, a_i, \alpha_i)$ convertidos exactamente a la unidad objetivo (e.g., mm) y un salto térmico $\Delta T$ (K):

$$\mu_i = n_i + \frac{t_i^+ + t_i^-}{2}, \qquad h_i = \frac{t_i^+ - t_i^-}{2} \ge 0$$

$$G_{\text{nom}} = \sum_{i=1}^{n} a_i n_i, \qquad \Delta_{\text{shift}} = \sum_{i=1}^{n} a_i (\mu_i - n_i), \qquad \Delta L_{\text{th}} = \Delta T \sum_{i=1}^{n} a_i \mu_i \alpha_i$$

$$G_{\text{mean}} = G_{\text{nom}} + \Delta_{\text{shift}} + \Delta L_{\text{th}}, \qquad T_{\text{WC}} = \sum_{i=1}^{n} |a_i| h_i, \qquad T_{\text{RSS}} = k_{\text{RSS}} \sqrt{\sum_{i=1}^{n} (a_i h_i)^2}$$

$$G_{\min,\text{WC}} = G_{\text{mean}} - T_{\text{WC}}, \qquad G_{\min,\text{RSS}} = G_{\text{mean}} - T_{\text{RSS}}$$

donde la raíz cuadrada se computa exactamente en `Decimal.sqrt()` (34 dígitos) y $k_{\text{RSS}} \ge 1$ permite aplicar factores modificados (e.g., Bender $k = 1.5$). El motor detecta explícitamente cuatro trampas críticas:
1. **Holgura negativa enmascarada (`TOL_STACK_MASKED_NEGATIVE_CLEARANCE`):** $G_{\text{nom}} > 0$ y/o $G_{\min,\text{RSS}} \ge 0$, pero $G_{\min,\text{WC}} < 0$ (interferencia física real en montaje en peor caso).
2. **Omisión de desplazamiento de media asimétrico (`TOL_STACK_ASYMMETRIC_SHIFT_OMITTED`):** tolerancias unilaterales desplazan $\mu_i \ne n_i$ provocando $G_{\min,\text{WC}} < G_{\text{req}}$ cuando un cálculo ingenuo centrado en nominal parecía pasar.
3. **Agarre térmico diferencial (`TOL_STACK_THERMAL_BINDING`):** el ensamblaje pasa a temperatura ambiente pero se bloquea bajo $\Delta T$ (e.g., carcasa Al-7075 sobre eje Ti-6Al-4V en frío de crucero $-75\ \text{K}$).
4. **Límites invertidos (`TOL_INVALID_BOUNDS`):** $t_i^+ < t_i^-$.

### 4.3 Verificación GD&T Básica (ASME Y14.5-2018 / ISO 1101)
El motor `evaluate_gdt_callout` + `evaluate_virtual_condition_pair` implementa reglas sintácticas y geométricas exactas:
- **Controles soportados:** `position` (posición verdadera), `perpendicularity` (perpendicularidad), `concentricity` / `coaxiality` (concentricidad/coaxialidad), `flatness` (planitud) y `angularity` (angularidad).
- **Reglas de Datum Reference Frame (DRF):** exige al menos un datum no vacío para `position`, `perpendicularity`, `concentricity`, `coaxiality` y `angularity` (bloquea con `GDT_MISSING_REQUIRED_DATUM`), prohíbe datums en controles de forma como `flatness` (`GDT_DATUM_FORBIDDEN_ON_FORM`) y rechaza datums duplicados (`GDT_DUPLICATE_DATUM`).
- **Legalidad de modificadores `MMC`/`LMC` y Feature of Size (FOS):** rechaza `(M)` o `(L)` sobre superficies planas no-FOS (`GDT_INVALID_MMC_ON_NON_FOS`) y sobre `flatness`/`concentricity`/`coaxiality` (`GDT_INVALID_MODIFIER_FOR_CHARACTERISTIC`).
- **Tolerancia bonus exacta y zona diametral:** para un FOS interno (taladro) de tamaño nominal $D_{\text{nom}}$ con límites $[D_{\min}, D_{\max}]$, $\text{MMC} = D_{\min}$ y $\text{LMC} = D_{\max}$ (invertidos para un eje externo). Verificada la pertenencia $D_{\text{act}} \in [D_{\min}, D_{\max}]$ (`GDT_SIZE_OUT_OF_LIMITS`), el bonus bajo `(M)` es $b = D_{\text{act}} - \text{MMC}$ (interno) o $b = \text{MMC} - D_{\text{act}}$ (externo), con zona admisible $T_{\text{allow}} = t_{\text{geo}} + b$. La desviación de posición verdadera diametral se calcula como $d_{\text{TP}} = 2\sqrt{\Delta x^2 + \Delta y^2}$, atrapando explícitamente la confusión de factor $2\times$ cuando $\sqrt{\Delta x^2 + \Delta y^2} \le T_{\text{allow}} < d_{\text{TP}}$ (`GDT_TRUE_POSITION_EXCEEDED`).
- **Condición Virtual (Virtual Condition) en pares eje-taladro:** $VC_{\text{ext}} = \text{MMC}_{\text{pin}} + t_{\text{pin}}$, $VC_{\text{int}} = \text{MMC}_{\text{hole}} - t_{\text{hole}}$, holgura peor caso $c_{\text{VC}} = VC_{\text{int}} - VC_{\text{ext}}$. Bloquea con `GDT_VIRTUAL_CONDITION_CLASH` cuando $c_{\text{VC}} < c_{\text{req}}$, señalando explícitamente cuando la holgura nominal positiva enmascaraba interferencia.

### 4.4 Clashes, Holguras Mínimas y Reglas de Manufacturabilidad Aeroespacial (DFM)
- **Clashes y holguras 3D (`evaluate_clearance_and_clash`):** sobre distancias extraídas o cajas AABB 3D en `Decimal` puro, distingue penetración dura ($c_{\text{nom}} < 0 \Rightarrow$ `BREP_HARD_CLASH_DETECTED`), holgura negativa enmascarada por tolerancia ($c_{\text{nom}} \ge 0 \land c_{\text{WC}} < 0 \Rightarrow$ `CLEARANCE_MASKED_NEGATIVE`) y violación de holgura mínima requerida ($0 \le c_{\text{WC}} < c_{\text{req}} \Rightarrow$ `BREP_CLEARANCE_BELOW_MINIMUM`).
- **Distancia borde-taladro aeroespacial $e/D$ (`evaluate_edge_distance`):** evalúa tanto la relación nominal $e/D$ como la relación efectiva en peor caso de tolerancias:

$$(e/D)_{\text{WC}} = \frac{e_{\text{nom}} + t_e^- - t_{\text{pos}} / 2}{D_{\text{nom}} + t_D^+}$$

  Bloquea cualquier valor bajo el umbral mínimo estático aeroespacial $e/D < 1.5$ (`DFM_EDGE_DISTANCE_ED_BELOW_MIN` si falla ya en nominal; `DFM_EDGE_DISTANCE_WC_ED_BELOW_MIN` si el nominal $\ge 1.5$ enmascaraba una caída bajo $1.5$ en peor caso), verifica que el ligamento neto $e_{\min} - D_{\max}/2 > 0$, y emite aviso de revisión cuando $1.5 \le (e/D)_{\text{WC}} < 2.0$.
- **Espesor de pared mínimo (`evaluate_min_wall_thickness`):** calcula la pared remanente en peor caso $w_{\text{WC}} = w_{\text{nom}} + t_w^- - \Delta_{\text{LMC}}$ y bloquea con `DFM_MIN_WALL_VIOLATION` si $w_{\text{WC}} < w_{\min}$ (o `DFM_ZERO_OR_NEGATIVE_WALL` si $w_{\text{WC}} \le 0$).
- **Radio de acuerdo interno mínimo (`evaluate_min_fillet_radius`):** bloquea esquinas reentrantes agudas ($r \le 0$, singularidad elástica $K_t \to \infty$ e imposibilidad de fresado CNC) con `DFM_SHARP_REENTRANT_SINGULARITY`, radios inferiores al mínimo (`DFM_MIN_FILLET_RADIUS_VIOLATION`) y relaciones profundidad/radio de cajera excesivas ($h/r > 6$, `DFM_POCKET_DEPTH_TO_RADIUS_EXCEEDED`).

---

## 5. Resultados Verificados del Prototipo y Benchmark Sintético `B5`

### 5.1 Evidencia Determinista Verificada en Código (Offline)
El prototipo (`src/evidence_benchmarks/cad_design_inspector.py`), la suite de pruebas (`tests/test_cad_design_inspector.py`) y el benchmark sintético (`datasets/b5_design_inspector_cases.json`, 24 casos: 5 controles limpios `VALID_PASS` + 19 trampas `MUST_BLOCK_OR_FAIL`) se verificaron 100 % offline:

| Puerta de Verificación | Resultado Medido | Detalle Auditado |
| :--- | :--- | :--- |
| `tools/check_repo_integrity.py` | **PASS (0 violaciones)** | Cero literales/llamadas `float` y cero imports prohibidos `evidence_*` en `src/` y `scripts/` |
| `ruff check` & `ruff format --check` | **PASS (0 errores)** | Reglas `E, F, I, UP, B, SIM`, ancho 100, Python 3.12 |
| `pytest tests/test_cad_design_inspector.py` | **17 / 17 PASS (0.46 s)** | Pruebas unitarias, AST, ISQ, stackup, GD&T, AABB, DFM, B-Rep y suite E2E |
| Benchmark `b5_design_inspector_cases.json` | **24 / 24 exactos** | Veredictos 24/24, códigos canónicos 24/24, oráculos `Decimal` 24/24, JCS SHA-256 verificado, **URUP = 0**, **Over-block = 0** |

### 5.2 Cobertura de las 5 Trampas Obligatorias en `b5_design_inspector_cases.json`

| Trampa Solicitada | Casos en `b5_design_inspector_cases.json` | Código Canónico Verificado | Mecanismo de Detección |
| :--- | :--- | :--- | :--- |
| **Swap `in`/`mm` ($25.4\times$)** | `B5-DI-03`, `B5-DI-04` | `UNIT_SWAP_IN_MM_MISMATCH` | Guardia ISQ bloquea unidad imperial en flujo `mm` sin conversión explícita (contraparte limpia: `B5-DI-02`) |
| **Holgura negativa enmascarada** | `B5-DI-05`, `B5-DI-15` | `TOL_STACK_MASKED_NEGATIVE_CLEARANCE`, `GDT_VIRTUAL_CONDITION_CLASH` | Detecta $G_{\text{nom}} > 0$ y $G_{\min,\text{RSS}} > 0$ con $G_{\min,\text{WC}} = -0.080000\ \text{mm}$, y $c_{\text{nom}} = +0.040000\ \text{mm}$ con $c_{\text{VC}} = -0.050000\ \text{mm}$ |
| **Datum omitido** | `B5-DI-10`, `B5-DI-11` | `GDT_MISSING_REQUIRED_DATUM` | Exige DRF no vacío en `position` y `perpendicularity` aunque la desviación medida sea pequeña |
| **Distancia borde-taladro $e/D < 1.5$** | `B5-DI-17`, `B5-DI-18` | `DFM_EDGE_DISTANCE_ED_BELOW_MIN`, `DFM_EDGE_DISTANCE_WC_ED_BELOW_MIN` | Atrapa fallo directo ($1.375000 < 1.5$) y fallo enmascarado por tolerancia (nominal $1.525000 \to$ WC $1.462963 < 1.5$) |
| **Colisión ISO 80000 `rad` vs. `sr`** | `B5-DI-14` | `ISQ_KOQ_RAD_VS_SR_COLLISION` | Separa `plane_angle` (`rad`) de `solid_angle` (`sr`) pese a exponentes SI idénticos `(0,0,0,0,0,0,0)` |

---

## 6. Separación de Evidencias y Recomendaciones de Ingeniería

1. **(a) Resultados deterministas verificados por código:** todas las métricas numéricas, verificaciones de oráculo (24/24), pruebas `pytest` (17/17), checks `ruff` y auditoría AST de cero-float están demostradas localmente en este entorno con trazabilidad SHA-256.
2. **(b) Literatura científica y normas públicas verificadas:** las arquitecturas UV-Net, BRepNet, CADOps-Net, BRepGAT, GC-CAD, HG-CAD, DeepCAD, SolidGen, BrepGen, AutoBrep, NURBGen, BR-DF, CMT, BrepARG, BenchCAD, ArtiCAD y las comparativas STEP AP242 / ASME Y14.5 / ISO GPS proceden exclusivamente de artículos públicos indexados citados en este documento.
3. **(c) Recomendaciones de ingeniería que requieren validación sobre modelos industriales reales:**
   - Integrar el worker externo OCCT/build123d (en contenedor aislado LGPL) para extraer automáticamente los tensores UV-grid, distancias exactas `BRepExtrema_DistShapeShape`, volúmenes signados y entidades STEP AP242 `geometric_tolerance` desde archivos `.stp`/`.step` reales antes de pasarlos a `cad_design_inspector.py`.
   - Extender el motor GD&T de 2D/1D a pilas 3D vectoriales/torsor (*Small Displacement Torsor* / Jacobian-Torsor) y tolerancias de perfil compuesto/dinámico ASME Y14.5-2018 sobre superficies NURBS reales [cite: 1971(2387,2394)], validando contra informes CMM reales y revisión humana CVE (Part 21J).
   - Evaluar modelos B-Rep open-source entrenados sobre corpus permisivos (e.g., ABC, Fusion 360 Gallery, BenchCAD CC-BY-4.0 [cite: 1965(2320)]) como capa de percepción frontal, manteniendo inalterable la regla de que el LLM nunca sustituye al motor `Decimal` ni al revisor humano.

## References
<!-- citation_style: ieee; numbering: sequential -->

[1] N. Heidari and A. Iosifidis, [**Geometric Deep Learning for Computer-Aided Design: A Survey**](https://doi.org/10.48550/arxiv.2402.17695), 2024. 10.48550/arxiv.2402.17695

[2] H. Zhang et al., [**BenchCAD: A Comprehensive, Industry-Standard Benchmark for Programmatic CAD**](https://openalex.org/W7161204262), 2026.

[3] P. K. Jayaraman et al., [**UV-Net: Learning from Boundary Representations**](https://doi.org/10.1109/cvpr46437.2021.01153), 2021. 10.1109/cvpr46437.2021.01153

[4] J. Lee, C. Yeo, S.-U. Cheon, J. H. Park, and D. Mun, [**BRepGAT: Graph neural network to segment machining feature faces in a B-rep model**](https://doi.org/10.1093/jcde/qwad106), 2023. 10.1093/jcde/qwad106

[5] S. Chen, [**Methods for investigating shape-based similarity in CAD models**](https://openalex.org/W7002124655), 2024.

[6] Y. Quan, H. ZHao, J. Yi, and Y. Chen, [**Self-supervised Graph Neural Network for Mechanical CAD Retrieval**](https://doi.org/10.48550/arxiv.2406.08863), 2024. 10.48550/arxiv.2406.08863

[7] S. Bian et al., [**HG-CAD: Hierarchical Graph Learning for Material Prediction and Recommendation in Computer-Aided Design**](https://doi.org/10.1115/1.4063226), 2023. 10.1115/1.4063226

[8] K. Gkrispanis, [**Enhancing Machining Feature Recognition in CAD Models through Transfer Learning on BRepNet**](https://doi.org/10.15480/882.13539), 2024. 10.15480/882.13539

[9] M. Usama, M. S. Khan, D. Stricker, and M. Z. Afzal, [**NURBGen: High-Fidelity Text-to-CAD Generation through LLM-Driven NURBS Modeling**](https://doi.org/10.48550/arxiv.2511.06194), 2025. 10.48550/arxiv.2511.06194

[10] P. K. Jayaraman, J. G. Lambourne, N. Desai, K. D. D. Willis, A. Sanghi, and N. Morris, [**SolidGen: An Autoregressive Model for Direct B-rep Synthesis**](https://doi.org/10.48550/arxiv.2203.13944), 2022. 10.48550/arxiv.2203.13944

[11] P. Li, W. Zhang, W. Quan, B. Zhang, P. Wonka, and D. Yan, [**BrepGPT: Autoregressive B-rep Generation with Voronoi Half-Patch**](https://doi.org/10.48550/arxiv.2511.22171), 2025. 10.48550/arxiv.2511.22171

[12] S. Liu, W. Chen, and A. Wu, [**HiDiGen: Hierarchical Diffusion for B-Rep Generation with Explicit Topological Constraints**](https://openalex.org/W7151673115), 2026.

[13] X. Xu, J. G. Lambourne, P. K. Jayaraman, Z. Wang, K. D. D. Willis, and Y. Furukawa, [**BrepGen: A B-rep Generative Diffusion Model with Structured Latent Geometry**](https://doi.org/10.48550/arxiv.2401.15563), 2024. 10.48550/arxiv.2401.15563

[14] X. Xu, P. K. Jayaraman, J. G. Lambourne, Y. Liu, D. Malpure, and P. Meltzer, [**AutoBrep: Autoregressive B-Rep Generation with Unified Topology and Geometry**](https://doi.org/10.48550/arxiv.2512.03018), 2025. 10.48550/arxiv.2512.03018

[15] J. Lu, Y. Li, H. Li, J. Guo, and Y. Guo, [**Flatten The Complex: Joint B-Rep Generation via Compositional $k$-Cell Particles**](https://openalex.org/W7125877984), 2026.

[16] J. Wu et al., [**CMT: A Cascade MAR with Topology Predictor for Multimodal Conditional CAD Generation**](https://doi.org/10.1109/iccv51701.2025.00659), 2025. 10.1109/iccv51701.2025.00659

[17] J. Li, Y. Bai, Y. Dai, H. Guo, H. Gan, and Y. Shi, [**AutoRegressive Generation with B-rep Holistic Token Sequence Representation**](https://openalex.org/W7125759839), 2026.

[18] F. Zhang, P. K. Jayaraman, X. Xu, and Y. Furukawa, [**B-Rep Distance Functions (BR-DF): How to Represent a B-Rep Model by Volumetric Distance Functions?**](https://openalex.org/W7106476653), 2025.

[19] E. Dupont et al., [**CADOps-Net: Jointly Learning CAD Operation Types and Steps from Boundary-Representations**](https://doi.org/10.48550/arxiv.2208.10555), 2022. 10.48550/arxiv.2208.10555

[20] L. Wang et al., [**Text2CAD-Bench: A Benchmark for LLM-based Text-to-Parametric CAD Generation**](https://openalex.org/W7161917101), 2026.

[21] M. S. Khan, S. Sinha, T. U. Sheikh, D. Stricker, S. A. Ali, and M. Z. Afzal, [**Text2CAD: Generating Sequential CAD Models from Beginner-to-Expert Level Text Prompts**](https://doi.org/10.48550/arxiv.2409.17106), 2024. 10.48550/arxiv.2409.17106

[22] Y. Shui et al., [**ArtiCAD: Articulated CAD Assembly Design via Multi-Agent Code Generation**](https://openalex.org/W7154655232), 2026.

[23] J. Barkley, R. Loghmani, and A. B. Farimani, [**CADSmith: Multi-Agent CAD Generation with Programmatic Geometric Validation**](https://openalex.org/W7144391065), 2026.

[24] F. M. Proctor, G. V. D. Hoorn, and R. R. Lipman, [**Automating Robot Planning Using Product and Manufacturing Information**](https://doi.org/10.1016/j.procir.2016.02.139), 2016. 10.1016/j.procir.2016.02.139

[25] Z. Humienny, [**Can ISO GPS and ASME Tolerancing Systems Define the Same Functional Requirements?**](https://doi.org/10.3390/app11178269), 2021. 10.3390/app11178269

[26] R. Furferi, [**Tolerance analysis methods for the application of ISO AND ASME GD&T to mechanical component: 2D and 3D case studies**](https://doi.org/10.51393/j.jamst.2025020), 2024. 10.51393/j.jamst.2025020

[27] H. Mahmoud, V. Dhokia, and A. Nassehi, [**STEP-based Conceptual Framework for Measurement Planning Integration**](https://doi.org/10.1016/j.procir.2016.02.037), 2016. 10.1016/j.procir.2016.02.037

[28] J. Li, Y. Luo, Y. Lou, and X. Zhou, [**ReCAD: Reinforcement Learning Enhanced Parametric CAD Model Generation with Vision-Language Models**](https://openalex.org/W7113915832), 2025.

[29] X. Dong et al., [**HistCAD: A Constraint-Aware Parametric History-Based CAD Representation, Dataset, and Benchmark with Industrial Complexity**](https://openalex.org/W7131319606), 2025.
