<!--  Thanks for your contribution to LMCache!  Here are some tips for you:
1. Make sure to read the Contributing Guide before submitting your PR: https://github.com/LMCache/LMCache/blob/dev/CONTRIBUTING.md#submitting-a-pull-request
2. After you open this PR, post the link in #pr-reviews in the LMCache Slack workspace so a reviewer picks it up: https://app.slack.com/t/lmcacheworkspace/join/N5cXfvSKdVj
3. If this PR closes another issue, add 'Fixes #<issue number>' somewhere in the PR summary. GitHub will automatically close that issue when this PR gets merged. Alternatively, adding 'Refs #<issue number>' will not close the issue, but help provide the reviewer more context.-->

**What this PR does / why we need it**:

**Special notes for your reviewers**:

**AI-generated PR explainer** (for AI-assisted PRs):
<!-- Follow .claude/skills/create-pr-explainer/SKILL.md. Link the bilingual HTML
attachment and identify the SHA it explains. If the PR is documentation-only
or straightforward to review, give the current head SHA and the reason for
skipping. If keeping a guide from an earlier head, also give the current head
SHA and explain why the cumulative changes did not require a new guide. -->

**If applicable**:

- [ ] this PR contains user facing changes - docs added
- [ ] this PR contains unit tests
- [ ] this PR adds a public class or function, or changes the arguments of an
      existing public function (coding standard Section 4.7) - approved issue or
      design doc: <!-- link; the approver must be a CODEOWNER of the path -->

**CI scope after "Ready for review"**:
<!-- While the PR is a draft, CI runs only the CPU unit tests on Python 3.12.
Clicking "Ready for review" runs Code Quality first, then the CPU unit tests and
CPU device tests on the entries ticked below. A Python or OS group with nothing
ticked runs every entry. Converting the PR back to draft cancels the in-flight
runs, including Buildkite builds. -->

CPU unit tests (**Test**), Python versions:

- [ ] `py3.11`
- [ ] `py3.12`
- [ ] `py3.13`
- [ ] `py3.14`

CPU device tests (**CPU device**), runner OS:

- [ ] `ubuntu-24.04` — also runs the gRPC request-transport legs
- [ ] `macos-latest`

Rust (`rust/raw_block`): these run whenever a raw-block file changes; tick to
run them anyway.

- [ ] `rust` — Rust unit tests and raw-block temp-file tests

<details>
<summary>Before marking ready for review</summary>

- [ ] I reviewed every changed line since the latest update, including generated or
      agent-assisted changes.
- [ ] I ran the relevant local checks and recorded the commands and results above.
- [ ] I confirmed the description matches the final diff and documents any missing coverage
      or compatibility concerns.
- [ ] I confirmed every commit has a DCO `Signed-off-by` trailer.
- [ ] I stated whether AI assistance was used in **Special notes for your reviewers**.
- [ ] If AI assistance was used, this PR is a draft and the explainer section
      records the decision for the current head.
- [ ] If an HTML guide is linked, it gives a reviewer enough context and its
      walkthrough, diagrams, and test rationale still apply to the current diff.

</details>

---

## Guardrails Mecânicos Arkhe

- [ ] **Teste consumidor que falha:** se esta mudança for removida ou revertida, qual teste consumidor/negativo falha imediatamente? (Informe o caminho e o nome do teste: `...`)
- [ ] **Contrato/interface antes da implementação:** alterações de contrato/interface/schema foram registradas em commit separado antes da implementação.
- [ ] **Workflows reusáveis do Guardrail Hub e orçamento de arquivos:** qualquer adição ou alteração de workflow reusável pinado em `rafael-arkhe/arkhe` está explicitamente justificada neste PR e o diff está restrito ao escopo mínimo necessário.

<!-- BEGIN: arkhe-decision-block -->
## Bloco Decisório (Reversibilidade e Anti-Viés)

> Bloco canônico auditado pelo Guardrail Hub (`rafael-arkhe/arkhe`). Não remova nem esvazie estas seções em repositórios consumidores.

1. **Reversibilidade (Tipo de Decisão — `2-way` vs `1-way`):**
   - [ ] Porta de 2 vias (`2-way`: reversível sem migração destrutiva ou quebra de contrato)
   - [ ] Porta de 1 via (`1-way`: irreversível ou de alto custo de reversão — quebra de ABI/schema, migração destrutiva ou mudança de fronteira de confiança — exige revisão reforçada)
2. **Plano de Rollback / Reversão:**
   - Como reverter esta mudança com segurança caso surja regressão (ex.: `git revert`, feature flag, restauração de pin SHA).
3. **Anti-Viés e Alternativas Consideradas (*Steelman*):**
   - Qual foi a melhor alternativa concreta avaliada e descartada (*steelman*), e qual critério objetivo sustentou a escolha atual (mitigando viés de confirmação e ancoragem)?
4. **Pré-Morte (Pre-mortem), Efeito de 2ª Ordem e Suposição Crítica:**
   - Qual suposição central, se falsa em produção (ou em incidente em 90 dias), faria esta mudança falhar silenciosamente ou degradar o sistema?
5. **Critério de Falha (Fail-Closed / Kill-Switch):**
   - Qual sinal objetivo aciona bloqueio fail-closed ou rollback imediato?
6. **Raio de Impacto (Blast Radius):**
   - Quais módulos, contratos públicos, workflows ou repositórios consumidores são afetados?
7. **Evidência Falsificável / Teste Consumidor:**
   - Qual teste automatizado (ou verificação empírica reproduzível) falha sem esta mudança e passa após a correção?
<!-- END: arkhe-decision-block -->

