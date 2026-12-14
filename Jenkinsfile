// ============================================================================
//  The SAME DevSecOps pipeline as .github/workflows/ci.yml + cd.yml,
//  written for Jenkins - for teams (most older banks) that still run Jenkins.
//
//  GitHub Actions            ->  Jenkins
//  job / step                ->  stage / steps
//  environment + reviewers   ->  input step (submitter = approver group)
//  GitHub Secrets / OIDC     ->  Credentials plugin / Vault plugin
//  reusable workflow         ->  shared library (@Library)
//  runner                    ->  agent (ephemeral K8s pod agent recommended)
//
//  Plugins used: Pipeline, Docker Pipeline, Credentials Binding,
//  Pipeline Utility Steps, JUnit, Timestamper, AnsiColor (optional).
//  Credentials to create (IDs): ghcr-creds, cosign-key, cosign-password,
//  dast-api-key, kubeconfig-sit, kubeconfig-prod
// ============================================================================

pipeline {
    agent { label 'docker' }  // ephemeral agent with Docker; never the controller

    options {
        timestamps()
        timeout(time: 60, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '50', artifactNumToKeepStr: '20'))
        disableConcurrentBuilds()
        skipDefaultCheckout(false)
    }

    environment {
        REGISTRY         = 'ghcr.io'
        IMAGE            = 'ghcr.io/satyam88/bank-devsecops-pipeline'
        PYTHON_IMAGE     = 'python:3.13-slim'
        GITLEAKS_IMAGE   = 'zricethezav/gitleaks:v8.30.1'
        SEMGREP_IMAGE    = 'semgrep/semgrep:1.189.0'
        TRIVY_IMAGE      = 'aquasec/trivy:0.77.0'
        CHECKOV_IMAGE    = 'bridgecrew/checkov:3.4.15'
        ZAP_IMAGE        = 'ghcr.io/zaproxy/zaproxy:stable'
        CANDIDATE        = "securebank:${env.BUILD_NUMBER}"
    }

    stages {

        // ------------------------------------------------------------ CI gates
        stage('Security & quality gates') {
            parallel {
                stage('Secret scan (Gitleaks)') {
                    steps {
                        sh '''
                          mkdir -p reports
                          docker run --rm -v "$PWD:/repo" -w /repo $GITLEAKS_IMAGE \
                            git --config .gitleaks.toml --redact \
                            --report-format sarif --report-path reports/gitleaks.sarif
                        '''
                    }
                }
                stage('SAST (Semgrep)') {
                    steps {
                        sh '''
                          mkdir -p reports
                          docker run --rm -v "$PWD:/src" -w /src $SEMGREP_IMAGE \
                            semgrep scan --metrics=off --error \
                              --config p/python --config p/owasp-top-ten --config p/secrets \
                              --config .semgrep/bank-rules.yml \
                              --sarif --output reports/semgrep.sarif
                        '''
                    }
                }
                stage('Lint, tests, Bandit, pip-audit') {
                    agent {
                        docker { image "${PYTHON_IMAGE}"; reuseNode true }
                    }
                    steps {
                        sh '''
                          python -m venv /tmp/venv && . /tmp/venv/bin/activate
                          pip install -q -r requirements-dev.txt
                          ruff check . && ruff format --check .
                          bandit -r app -c pyproject.toml --severity-level medium
                          pip-audit -r requirements.txt --strict
                          pytest
                        '''
                    }
                    post {
                        always { junit allowEmptyResults: true, testResults: 'reports/junit.xml' }
                    }
                }
                stage('IaC scan (Checkov)') {
                    steps {
                        sh '''
                          docker run --rm -v "$PWD:/src" -w /src $CHECKOV_IMAGE \
                            --config-file .checkov.yaml --compact
                        '''
                    }
                }
            }
        }

        // --------------------------------------------------------- build + scan
        stage('Build image') {
            steps {
                sh 'docker build -t $CANDIDATE .'
            }
        }

        stage('Image scan (Trivy)') {
            steps {
                sh '''
                  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:/src" -w /src \
                    $TRIVY_IMAGE image --severity HIGH,CRITICAL --ignore-unfixed \
                    --ignorefile .trivyignore --exit-code 1 $CANDIDATE
                '''
            }
        }

        // Everything below runs only for main (the release branch)
        stage('Push, SBOM, sign') {
            when { branch 'main' }
            steps {
                withCredentials([
                    usernamePassword(credentialsId: 'ghcr-creds', usernameVariable: 'REG_USER', passwordVariable: 'REG_PASS'),
                    file(credentialsId: 'cosign-key', variable: 'COSIGN_KEY'),
                    string(credentialsId: 'cosign-password', variable: 'COSIGN_PASSWORD')
                ]) {
                    sh '''
                      echo "$REG_PASS" | docker login $REGISTRY -u "$REG_USER" --password-stdin
                      TAG="$IMAGE:$(git rev-parse HEAD)"
                      docker tag $CANDIDATE "$TAG"
                      docker push "$TAG"
                      DIGEST=$(docker inspect --format='{{index .RepoDigests 0}}' "$TAG")
                      echo "$DIGEST" > image-digest.txt

                      # SBOM (CycloneDX) with Syft
                      docker run --rm anchore/syft:v1.57.2 "$DIGEST" -o cyclonedx-json > sbom.cdx.json

                      # Jenkins has no OIDC identity like GitHub, so sign with a
                      # key held in Jenkins credentials (or a KMS key: --key awskms://...)
                      cosign sign --yes --key "$COSIGN_KEY" "$DIGEST"
                      cosign attest --yes --key "$COSIGN_KEY" --type cyclonedx --predicate sbom.cdx.json "$DIGEST"
                    '''
                }
            }
        }

        stage('DAST (OWASP ZAP)') {
            when { branch 'main' }
            steps {
                withCredentials([string(credentialsId: 'dast-api-key', variable: 'DAST_KEY')]) {
                    sh '''
                      DIGEST=$(cat image-digest.txt)
                      docker network create dast-$BUILD_NUMBER || true
                      docker run -d --name app-$BUILD_NUMBER --network dast-$BUILD_NUMBER \
                        -e BANK_API_KEY="$DAST_KEY" -e APP_ENV=test "$DIGEST"
                      sleep 5
                      docker run --rm --network dast-$BUILD_NUMBER -v "$PWD/.zap:/zap/wrk:rw" \
                        -e ZAP_AUTH_HEADER=X-API-Key -e ZAP_AUTH_HEADER_VALUE="$DAST_KEY" \
                        $ZAP_IMAGE zap-api-scan.py -t http://app-$BUILD_NUMBER:8080/openapi.json \
                        -f openapi -c rules.tsv -I -r zap-report.html
                    '''
                }
            }
            post {
                always {
                    sh 'docker rm -f app-$BUILD_NUMBER || true; docker network rm dast-$BUILD_NUMBER || true'
                }
            }
        }

        // ---------------------------------------------------------------- deploy
        stage('Deploy to SIT') {
            when { branch 'main' }
            steps {
                withCredentials([file(credentialsId: 'kubeconfig-sit', variable: 'KUBECONFIG')]) {
                    sh '''
                      DIGEST=$(cat image-digest.txt)
                      sed "s|ghcr.io/your_org/your_repo@sha256:[0-9a-f]*|$DIGEST|; s|value: production|value: sit|" \
                        k8s/deployment.yaml > sit.yaml
                      kubectl apply -f sit.yaml
                      kubectl -n securebank rollout status deploy/transfer-api --timeout=180s
                    '''
                }
            }
        }

        stage('Change approval (CAB)') {
            when { branch 'main' }
            steps {
                // submitter = Jenkins group of change approvers. Jenkins records WHO
                // approved; the person who merged must not be in this group.
                timeout(time: 24, unit: 'HOURS') {
                    input message: 'Approve production deployment?',
                          ok: 'Deploy to production',
                          submitter: 'change-approvers',
                          parameters: [string(name: 'CHANGE_TICKET', description: 'ServiceNow change number, e.g. CHG0012345')]
                }
            }
        }

        stage('Deploy to PRODUCTION') {
            when { branch 'main' }
            steps {
                withCredentials([file(credentialsId: 'kubeconfig-prod', variable: 'KUBECONFIG')]) {
                    sh '''
                      DIGEST=$(cat image-digest.txt)
                      sed "s|ghcr.io/your_org/your_repo@sha256:[0-9a-f]*|$DIGEST|" k8s/deployment.yaml > prod.yaml
                      kubectl apply -f prod.yaml
                      if ! kubectl -n securebank rollout status deploy/transfer-api --timeout=300s; then
                        kubectl -n securebank rollout undo deploy/transfer-api
                        exit 1
                      fi
                    '''
                }
            }
        }
    }

    post {
        always {
            // Audit evidence: keep every report with the build record
            archiveArtifacts allowEmptyArchive: true,
                artifacts: 'reports/**, coverage.xml, sbom.cdx.json, image-digest.txt, .zap/zap-report.html, *.yaml'
        }
        cleanup {
            sh 'docker rmi $CANDIDATE || true'
            cleanWs()
        }
    }
}
