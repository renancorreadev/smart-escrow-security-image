# solidity-security-toolbox

Imagem Docker com as ferramentas de segurança de smart contracts e uma CLI única, a `sec`, para rodá-las em **qualquer
projeto Foundry**, no CI ou na máquina local. Sem configuração, a `sec` descobre o que rodar em cada projeto.

| Ferramenta | Versão | O que faz |
| --- | --- | --- |
| [Slither](https://github.com/crytic/slither) | 0.11.6 | análise estática (SARIF na aba Security) |
| [Wake](https://github.com/Ackee-Blockchain/wake) | 5.0.0 | detectores de vulnerabilidade (SARIF na aba Security) |
| [Foundry](https://github.com/foundry-rs/foundry) | v1.10.1 | campanhas de fuzz e invariantes |
| [Echidna](https://github.com/crytic/echidna) | 2.4.0 | fuzzing de propriedades com estado |
| [Medusa](https://github.com/crytic/medusa) | v1.5.1 | fuzzing de propriedades com estado, em paralelo (compilado do código-fonte) |
| [Halmos](https://github.com/a16z/halmos) | 0.3.3 | execução simbólica (`check_*`) |
| [Certora Prover](https://github.com/Certora/CertoraProver) | 8.21.0 | verificação formal, **local e open source, sem chave** |

Também vêm prontos, para ferramentas próprias do projeto:
- **Rust** 1.100.1 (rustup, perfil mínimo), com `cargo install` funcionando no CI;
- **Python** 3.12, com `pip`, `venv` e cabeçalhos;
- `build-essential` e `pkg-config`, para `cargo build` e pacotes Python com extensão nativa.

O Python do Ubuntu 24.04 bloqueia `pip install` no sistema (PEP 668): use `python3 -m venv`.

Tudo com versão fixada e download conferido por SHA-256 no [`Dockerfile`](Dockerfile). Imagem para `linux/amd64` e
`linux/arm64` (Apple silicon), construída em runners nativos de cada arquitetura.

> **Halmos só no amd64.** Os solvers que ele fixa (`z3-solver` 4.12.6.0 e `yices-solver`) não publicam wheel para
> Linux arm64. Na imagem arm64, `sec halmos` é pulado com o motivo. No Mac, rode a imagem com
> `--platform linux/amd64` ou instale o Halmos nativamente. O CI do GitHub usa amd64 e roda tudo.

## Uso no GitHub Actions

```yaml
jobs:
  seguranca:
    name: seguranca-contratos
    uses: renancorreadev/solidity-security-toolbox/.github/workflows/sec.yml@<sha>
    permissions:
      contents: read
      security-events: write # achados do Slither e do Wake na aba Security
      actions: read
    with:
      image: ghcr.io/renancorreadev/solidity-security-toolbox@sha256:<digest>
      profile: pr                     # ou release
      working-directory: .            # raiz do projeto Foundry no repositório
```

O workflow roda **um job por ferramenta**, em paralelo: `seguranca-contratos / slither`, `/ wake`, `/ foundry`,
`/ echidna`, `/ medusa`, `/ halmos` e `/ certora`. Cada um pode virar check obrigatório da branch. Cada job:

- publica uma seção no resumo da execução e anotações no PR;
- sobe os achados do Slither e do Wake para o *code scanning*, marcados no diff;
- guarda logs e relatórios como artefato (`sec-<ferramenta>-<perfil>`), inclusive os relatórios HTML da Certora.

Fixe o workflow por SHA e a imagem por **digest**: atualizar qualquer ferramenta passa a ser um PR que troca esses
dois valores.

## Uso local

Rode na raiz do projeto Foundry (onde está o `foundry.toml`). A tag `main` acompanha a branch principal; para
resultados reproduzíveis, use o digest de uma versão (`@sha256:...`), como no CI.

```sh
IMG=ghcr.io/renancorreadev/solidity-security-toolbox:main

docker run --rm -v "$PWD:/work" "$IMG" plan                     # o que rodaria, e com quais valores
docker run --rm -v "$PWD:/work" "$IMG" plan --profile release
docker run --rm -v "$PWD:/work" "$IMG" run --profile pr         # todas as ferramentas
docker run --rm -v "$PWD:/work" "$IMG" slither                  # uma ferramenta
docker run --rm "$IMG" versions
```

As aspas em `"$PWD:/work"` evitam o erro `invalid reference format` quando o caminho tem espaço.

### Shell dentro do container

```sh
docker run --rm -it -v "$PWD:/work" --entrypoint bash "$IMG"
```

Lá dentro estão no `PATH`: `sec`, `forge`, `cast`, `anvil`, `chisel`, `slither`, `crytic-compile`, `wake`, `echidna`,
`medusa`, `halmos` (só amd64), `certoraRun`, `z3`, `cvc5`, `java`, `cargo`, `rustc` e `python3`. Por exemplo:

```sh
forge test -vvv
echidna . --contract MyTest --test-mode foundry
certoraRun certora/conf/Token.conf --rule transferPreservesSupply
```

O `certoraRun` procura `solc-<versão>` no `PATH`: a imagem traz `solc-0.8.39`. Para outra versão, use
`sec certora`, que compila o projeto antes e expõe cada solc baixado.

Logs, SARIF, relatórios e o documento final (`sec report`, ver abaixo) ficam em `.sec/` dentro do projeto. Coloque no `.gitignore` do projeto o `.sec/` e os
caches que as ferramentas gravam na raiz: `crytic-export/`, `.wake/`, `wake.toml` (se gerado), `.medusa-artifact-hash`
e `slither_results.json`.

## Relatório (`sec report`)

Depois das ferramentas, `sec report` junta tudo o que elas deixaram em `.sec/` num **único arquivo HTML**
(`.sec/report.html`), em formato de documento. O arquivo não depende de internet: CSS, scripts, fontes e logo vão
dentro dele. Ele abre em qualquer navegador e vira PDF pelo *Imprimir*, com todas as seções abertas.

```sh
docker run --rm -v "$PWD:/work" "$IMG" run --profile pr
docker run --rm -v "$PWD:/work" "$IMG" report               # .sec/report.html
```

No CI, o workflow reutilizável gera o relatório num job `report`, depois de todas as ferramentas, e o publica como o
artefato `security-report-<perfil>` (90 dias). Para desligar, use `report: false`.

O documento tem:

| Seção | Conteúdo |
| --- | --- |
| Capa | título, organização, projeto, commit, branch, perfil e o veredito geral |
| Resumo executivo | números principais, texto automático e o resultado de cada ferramenta |
| Verificação formal | cada regra da Certora traduzida (ver abaixo), com filtro por resultado |
| Análise estática | achados de Slither e Wake por severidade, com o trecho de código e o link do detector |
| Fuzzing e simbólico | testes do Foundry, campanhas do Echidna e do Medusa e provas do Halmos, com a sequência mínima de chamadas quando algo falha |
| Premissas e limites | o que cada prova assume e o que não cobre |
| Evidências | repositório, commit, execução do CI, digest da imagem, versões e configuração aplicada |
| Glossário | os termos, para quem não é da área |

Os controles do documento:
- PT/EN;
- tema claro e escuro;
- abrir e fechar tudo;
- filtros;
- impressão.

### Como a Certora é traduzida

Os relatórios do Prover têm centenas de arquivos e árvores de chamada com milhares de linhas. Para cada regra, o
documento mostra:

- **o que ela garante**: o comentário `///` logo acima da regra, na spec, que é por isso obrigatório. Em português, o
  texto vem de um arquivo de traduções do projeto (ver abaixo);
- **o veredito em palavras**: *Provada* (vale para todas as entradas e estados), *Violada*, *Regra vazia* (passou sem
  verificar nada) ou *Inconclusiva* (o solver não terminou);
- **o resultado por função**, nas regras paramétricas;
- **o contraexemplo**, quando a regra falha, reduzido ao que importa:
  - as entradas que o Prover escolheu;
  - as premissas (`require`);
  - as chamadas da regra, com os argumentos e o que cada uma gravou no estado;
  - a asserção que falhou, com o valor de cada lado;
- **as premissas e os limites da spec**:
  - o comentário de cabeçalho;
  - as chamadas externas tratadas como resposta livre;
  - os laços desenrolados;
  - a quantidade de `require`;
  - a checagem de sanidade.

### Tema e textos do projeto

A toolbox usa um tema neutro. Cada projeto define o seu no `security.toml`:

```toml
[report]
title = "Relatório de segurança dos smart contracts"
organization = "Minha organização"
project = "Meu projeto"
classification = "Uso interno"              # selo na capa (opcional)
language = "pt"                             # idioma inicial: pt ou en
theme = "security/report/theme.toml"        # cores, fontes e logo
translations_pt = "security/report/rules.pt.toml"
```

O tema (`theme.toml`) define as cores (`[colors]`: `brand`, `on_brand`, `accent`, `ink`, `muted`, `surface`,
`surface_alt`, `line` e as variantes `dark_*`), as fontes (`[fonts]`: `heading`, `body` e `[fonts.files]` com arquivos
`.woff2`) e o `logo` (SVG ou PNG). Os arquivos são embutidos no HTML; sem eles, o documento usa as fontes do sistema e
uma barra na cor da marca no lugar do logo.

A cor da marca é usada só na moldura do documento: capa, títulos e botões. **Os resultados usam sempre as cores fixas
de status** (verde, âmbar, laranja e vermelho crítico), com ícone e texto. Assim, uma marca vermelha nunca se confunde
com "falhou".

O arquivo de traduções tem uma tabela por `.conf` e uma linha por regra; `_header` traduz o escopo da spec:

```toml
[Token]
_header = "Propriedades do Token, verificadas no contrato de implementação."
noMintWithoutRole = "Só quem tem o papel de emissor cria tokens."
```

## O que a `sec` roda sem configuração

| Ferramenta | Descoberta | Pulada quando |
| --- | --- | --- |
| slither | o projeto todo, sem `test/`, `script/` e `lib/` (salvo se houver `slither.config.json`) | nunca |
| wake | o projeto todo; gera `wake.toml` a partir do `foundry.toml` se não existir | nunca |
| foundry | funções `testFuzz*` e `invariant*` | não há nenhuma |
| echidna | cada contrato em `test/echidna/` | a pasta não existe |
| medusa | o `medusa.json` na raiz do projeto | não há `medusa.json` |
| halmos | funções `check_*` | não há nenhuma |
| certora | cada `certora/conf/*.conf` | não há nenhum |

Ferramenta pulada aparece como ⏭️ e não reprova. Rode `sec plan` para ver o que vai rodar e com quais valores.

## Perfis

| | `pr` (todo PR, minutos) | `release` (antes de uma release, horas) |
| --- | --- | --- |
| Slither | reprova em médio ou acima | igual |
| Wake | todos os detectores | igual |
| Foundry | fuzz 1.000 execuções; invariantes 256 × 64 | fuzz 50.000; invariantes 2.000 × 128 |
| Echidna | 50.000 chamadas por campanha | 2.000.000 |
| Medusa | 200.000 chamadas ou 10 min | 20.000.000 chamadas ou 2 h |
| Halmos | timeout de 60 s por propriedade | 600 s |
| Certora | só as regras de `pr_rules` (ou todas, se vazio) | todas as regras |

## `security.toml` (opcional)

Na raiz do projeto. A tabela `[ferramenta]` vale para os dois perfis; `[ferramenta.pr]` e `[ferramenta.release]` a
sobrescrevem.

```toml
[slither]
fail_on = "low"                 # low, medium ou high
filter_paths = "(^|/)(test|script|lib)/"
args = []                       # argumentos extras

[wake]
detectors = ["all"]             # ou nomes de detectores

[foundry]
match_test = "^(testFuzz|invariant)"
profile = "ci"                  # FOUNDRY_PROFILE, se quiser usar um perfil do foundry.toml
[foundry.release]
fuzz_runs = 100000
invariant_runs = 5000
invariant_depth = 256

[echidna]
dir = "test/echidna"
config = "test/echidna/echidna.yaml"   # padrão: test/echidna/echidna.yaml ou echidna.yaml, se existirem
[echidna.release]
test_limit = 5000000

[medusa]
config = "medusa.json"
[medusa.release]
test_limit = 50000000
timeout = 14400                 # segundos; vale o que chegar primeiro

[halmos]
match_test = "^check_"
match_contract = "Symbolic"
[halmos.pr]
match_test = "^check_(NoUnbackedMint|SupplyEqualsBalances)$"   # só as críticas no PR

[certora]
confs = "certora/conf/*.conf"   # ou uma lista
pr_rules = { Token = ["noMintWithoutRole", "supplyConservation"] }  # por nome do .conf

[halmos.release]
enabled = true                  # qualquer ferramenta: enabled = false a desliga
```

## Echidna sobre as invariantes do Foundry

O Echidna roda no modo `foundry`: chama o `setUp()` e confere cada função `invariant_*`. Mas ele fuzza só as funções
públicas do próprio contrato de teste e ignora o `targetContract` do forge-std. O padrão é um **adaptador**: um
contrato em `test/echidna/` que herda a suíte de invariantes e repassa as ações do handler. Assim, Foundry e Echidna
exploram as mesmas ações contra as mesmas propriedades, com um setup só. Veja [`example/`](example/).

Duas exigências do Echidna:
- o contrato de teste precisa ter `IS_TEST` (o `Test` do forge-std já tem), ou o `setUp()` não é chamado;
- o `setUp()` não pode usar cheatcodes que o Echidna não implementa: `vm.getNonce`, `vm.computeCreateAddress` e
  `vm.getBlockTimestamp`.

Exclua `test/echidna/*` do `forge test` (`no_match_path` no `foundry.toml`) para as invariantes não rodarem duas vezes.

## Medusa: harness próprio

O Medusa **não reaproveita** o adaptador do Echidna:
- ele não chama o `setUp()`; trata-o como mais uma função a fuzzar, e chamá-lo no meio da sequência zeraria o estado;
- só conta como propriedade uma função que **retorna `bool`**. As `invariant_*` que revertem com `require` não falham.

O harness do Medusa põe o setup no `constructor` e cada invariante numa função `property_*` que retorna `bool`, mas
pode chamar o mesmo handler das suítes Foundry e Echidna. Gere o `medusa.json` com `medusa init` e ajuste
`targetContracts`, `testing.propertyTesting.testPrefixes` (`["property_"]`) e
`compilation.platformConfig.args` (`["--foundry-compile-all"]`, para compilar `test/`). Veja
[`example/test/medusa/`](example/test/medusa/) e [`example/medusa.json`](example/medusa.json). A skill fizz gera
esse formato.

Quando uma propriedade quebra, o Medusa sai com o código 7 e a `sec` reprova o job.

## Detalhes que a `sec` resolve

- **Dynamic test linking do forge.** Com ele ligado, o forge reescreve os testes que fazem `new Contrato()`, e o
  build-info deixa de bater com os arquivos. O Slither aborta ou aponta a linha errada. A `sec` exporta
  `FOUNDRY_DYNAMIC_TEST_LINKING=false`, a menos que você já tenha definido.
- **Wake e solc novo.** O Wake 5.0.0 recusa solc acima da 0.8.38. O `wake` da imagem eleva o teto até a 0.8.39
  (`SEC_WAKE_MAX_SOLC` muda isso) e deve sair quando o Wake suportar a versão.
- **SARIF sem achados.** O Wake não grava arquivo quando não acha nada. A `sec` grava um SARIF vazio para o GitHub
  fechar os alertas já corrigidos.
- **Projeto em subpasta.** Os caminhos do SARIF são reescritos a partir da raiz do repositório.
- **Certora sem chave.** O Prover roda localmente e procura `solc-<versão>` no PATH. A `sec` compila o projeto e
  expõe cada solc baixado com esse nome.
- **Fora da imagem.** A `sec` também roda numa instalação própria das ferramentas: `CERTORA` aponta a pasta do Prover
  compilado (padrão `/opt/certora`) e `SEC_CERTORA_PYTHON` o Python com as dependências dele (padrão
  `/opt/venvs/certora/bin/python`). O `certoraRun` da imagem usa as mesmas variáveis.

## Desenvolvimento

O CI ([`image.yml`](.github/workflows/image.yml)) faz o seguinte:
- constrói a imagem nas duas arquiteturas e roda `sec run --profile pr` sobre o [`example/`](example/);
- reprova se alguma ferramenta não rodou;
- na `main`, publica `main` e `sha-<commit>` no GHCR;
- numa tag `vX.Y.Z`, publica também `X.Y.Z`, `X.Y` e `latest`;
- cada imagem publicada recebe uma atestação de proveniência:
  `gh attestation verify oci://ghcr.io/renancorreadev/solidity-security-toolbox@sha256:<digest> -R renancorreadev/solidity-security-toolbox`.

Para trocar a versão de uma ferramenta, altere o `ARG` e o SHA-256 no `Dockerfile`.

Licenças: as ferramentas mantêm as licenças delas (Slither, Echidna, Medusa e Halmos AGPL-3.0, Certora Prover
GPL-3.0, Wake ISC, Foundry MIT/Apache-2.0).

## Por que não partir da eth-security-toolbox

A [eth-security-toolbox](https://github.com/trailofbits/eth-security-toolbox) da Trail of Bits traz Slither, Echidna,
Medusa e Foundry, mas:
- instala sempre a versão mais recente no dia do build (o Foundry pode divergir do CI do projeto);
- a variante de CI é só amd64;
- usa Ubuntu 22.04.

O que ela não tem (Certora Prover, Wake, Halmos, solvers e a `sec`) é a maior parte desta imagem. Ela continua sendo
a referência para adotar ferramentas novas.
