import os
import json
import time
import psycopg2
import requests
import base64
import re
from time import sleep
from collections import defaultdict
from tqdm import tqdm  # Add tqdm for progress bar

from loguru import logger
METRIC5_JSONL_PATH = "../data/Metric5.jsonl_tmp.zst"
GITHUB_TOKEN = "your_token"  # Optional but recommended
HEADERS = {"Authorization": f"token {GITHUB_TOKEN}"} if GITHUB_TOKEN else {}
BASE_URL = "https://api.github.com"

BACKUP_DIR = "python/dependency_tool/backups_filtered_head_v2"

os.makedirs(BACKUP_DIR, exist_ok=True)


# Backup functions
def save_backup(file_name, data):
    backup_path = os.path.join(BACKUP_DIR, file_name)
    logger.info(f"Saving to {backup_path}")
    with open(backup_path, "w") as f:
        json.dump(data, f, indent=2)


def load_backup(file_name):
    backup_path = os.path.join(BACKUP_DIR, file_name)
    if os.path.exists(backup_path):
        with open(backup_path, "r") as f:
            return json.load(f)
    return None


# Step 1: Request GitHub API for Go repositories with go.mod file
from tqdm import tqdm
import requests
from time import sleep


from tqdm import tqdm


def search_top_go_repos(max_results=10, previous_repos=[]):

    repos = previous_repos or []
    treated_repo_names = [repo["full_name"] for repo in repos]
    ranges = [
        (100000, 50000),
        (50000, 20000),
        (20000, 10000),
        (10000, 5000),
        (5000, 2000),
        (2000, 1000),
        (1000, 500),
        (500, 100),
        (100, 50),
        (50, 30),
        (30, 20),
        (20, 10),
    ]
    PER_PAGE = 100
    with tqdm(total=max_results, desc="Fetching Repositories", unit="repo") as pbar:
        for min_stars, max_stars in ranges:
            page = 1
            while True:
                params = {
                    "q": f"language:go stars:{max_stars}..{min_stars}",
                    "sort": "stars",
                    "order": "desc",
                    "per_page": PER_PAGE,
                    "page": page,
                }
                resp = requests.get(
                    f"{BASE_URL}/search/repositories",
                    headers=HEADERS,
                    params=params,
                )
                if resp.status_code != 200:
                    break  # Stop paging if GitHub returns an error
                items = resp.json().get("items", [])
                if not items:
                    break

                for item in items:
                    try:
                        full_name = item["full_name"]
                        if full_name in treated_repo_names:
                            tqdm.write("skipped " + full_name)
                            pbar.update(1)
                            continue
                        contents_url = f"{BASE_URL}/repos/{full_name}/contents/go.mod"
                        r = requests.get(contents_url, headers=HEADERS)
                        if r.status_code == 200:
                            repos.append(item)
                            pbar.update(1)
                            if len(repos) >= max_results:
                                save_backup("repos.json", repos)
                                return repos[:max_results]
                    except Exception as e:
                        print(e)
                        save_backup("repos.json", repos)
                        continue
                page += 1
                sleep(1)
    save_backup("repos.json", repos)
    return repos[:max_results]


import pyzstd

# Step 2: Parse the go.mod files and return dependencies and their tags


def get_vuln_set():
    fork_url = set()

    with pyzstd.open(
        METRIC5_JSONL_PATH,
        "r",
    ) as file:
        for line in file:
            obj = json.loads(line)
            forks = obj["urls"]
            fork_url.update(forks)
    return fork_url


def fetch_go_mod(full_name):
    url = f"{BASE_URL}/repos/{full_name}/contents/go.mod"
    resp = requests.get(url, headers=HEADERS)
    if resp.status_code != 200:
        return None
    content = resp.json().get("content", "")
    encoding = resp.json().get("encoding")
    if encoding != "base64":
        return None
    decoded = base64.b64decode(content).decode("utf-8", errors="replace")
    return decoded


import re


# Function to check if the swhid exists in the database
def check_swhid_exists(conn, swhid_to_check):
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT 1
                FROM cve_swhid_mapping
                WHERE vulnerable_swhid = %s
                LIMIT 1;
                """,
                (swhid_to_check,),
            )
            return cursor.fetchone() is not None
    except psycopg2.DatabaseError as e:
        print(f"Database error: {swhid_to_check}")
        raise


def create_materialized_view(conn):
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                CREATE MATERIALIZED VIEW cve_mapping AS
                SELECT csm.vulnerable_swhid, r.cveid
                FROM cve_swhid_mapping csm
                JOIN ranges r ON csm.range_id = r.id;
                """
            )
            conn.commit()
            print("Materialized view 'cve_mapping' created successfully.")
    except psycopg2.DatabaseError as e:
        print(f"Database error: {e}")
        conn.rollback()


# Function to get the corresponding cve for an swhid
def get_cves_for_swhid(conn, swhid_to_check):
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT cveid
                FROM cve_mapping
                WHERE vulnerable_swhid = %s;
                """,
                (swhid_to_check,),
            )
            results = cursor.fetchall()
            return [row[0] for row in results] if results else None
    except psycopg2.DatabaseError as e:
        print(f"Database error: {e}")
        return None


connection_params = {
    "host": "localhost",
    "port": "5433",
    "dbname": "swhosv",
    "user": "postgres",
    "password": "password",
}


def extract_dependencies(go_mod_content, head_filtered_vuln_dict):
    dependencies = []
    for line in go_mod_content.strip().splitlines():
        line = line.strip()  # Remove leading and trailing spaces
        # Match any line that looks like a dependency URL followed by a tag
        match = re.match(r"(\S+)\s+(\S+)", line)
        if match:
            dependency_url = match.group(1)
            tag = match.group(2)
            if (
                "https://"
                + ("/".join(dependency_url.removeprefix("https://").split("/")[:3]))
            ) in head_filtered_vuln_dict:
                dependencies.append((dependency_url, tag))
    return dependencies


# Step 4: Fetch the commit hash for each dependency and tag using GitHub API
def get_commit_hash_from_tag(dependency_url: str, tag, retries=3, delay=2):
    if "github" not in dependency_url:
        return None
    repo_name = "/".join(dependency_url.removeprefix("https://").split("/")[1:3])
    url = f"https://api.github.com/repos/{repo_name}/git/refs/tags/{tag}"

    for _ in range(retries):
        try:
            response = requests.get(url, headers=HEADERS)
            if response.status_code == 200:
                ref_data = response.json()
                commit_hash = ref_data.get("object", {}).get("sha")
                return commit_hash
            else:
                tqdm.write(
                    f"Error fetching commit for {dependency_url}@{tag}: {response.status_code}"
                )
                return None
        except ConnectionError | AttributeError as e:
            tqdm.write(
                f"{type(e).name} error fetching commit for {dependency_url}@{tag}, retrying..."
            )
            time.sleep(delay)  # Delay before retrying

    tqdm.write(
        f"Failed to fetch commit for {dependency_url}@{tag} after {retries} attempts."
    )
    return None


# Step 5: Update the mapping with commit hashes
def update_with_commits(repo_map, existing_updated_map):
    existing_updated_map = existing_updated_map or defaultdict(list)
    updated_map = defaultdict(list)
    seen_tags = set()
    try:
        for repo_url, dependencies in tqdm(
            repo_map.items(), desc=f"Getting version's corresponding commits"
        ):
            dep_list = []
            for dep_url, tag in dependencies:
                if (dep_url, tag) not in seen_tags:
                    if repo_url in existing_updated_map:
                        tqdm.write(f"skipped {repo_url}")
                        updated_map[repo_url] = existing_updated_map[repo_url]
                        continue
                    commit_hash = get_commit_hash_from_tag(dep_url, tag)
                    if commit_hash:
                        dep_list.append((dep_url, tag, commit_hash))
                        seen_tags.add((dep_url, tag))
                updated_map[repo_url] = dep_list
    except Exception as e:
        save_backup("updated_map.json", updated_map)
        print(f"Crashed during step 4: {str(e)}")
        raise e

    return updated_map


# Step 6: Match vulnerable commits and update the map with CVE
def detect_vulnerabilities(repo_map):
    with psycopg2.connect(**connection_params) as conn:
        create_materialized_view(conn)
        vuln_map = defaultdict(list)
        with tqdm(
            total=len(repo_map), desc="Fetching Repositories", unit="repo"
        ) as pbar:
            for repo_url, deps in repo_map.items():
                for dep_url, tag, commit_hash in deps:
                    corresponding_cves = get_cves_for_swhid(conn, commit_hash)
                    if corresponding_cves:
                        for corresponding_cve in corresponding_cves:
                            vuln_map[repo_url].append(
                                (dep_url, tag, commit_hash, corresponding_cve)
                            )
                pbar.update(1)

        save_backup("vulnerable_repos.json", vuln_map)
        return vuln_map


def main():
    # Step 1: Load repos from backup or search
    # repos = load_backup("repos.json")
    previous_repos = load_backup("repos.json")
    repos = search_top_go_repos(3500, previous_repos)

    # Step 2: Load repo_map from backup or fetch go.mod and extract dependencies
    repo_map = load_backup("repo_map.json") or defaultdict(list)

    valid_vuln_set = get_vuln_set()

    try:
        for repo in tqdm(repos, desc="Fetching go.mod files"):
            full_name = repo["full_name"]
            if repo["html_url"] in repo_map:
                tqdm.write("skipped " + repo["html_url"])
                continue
            go_mod_content = fetch_go_mod(full_name)
            if not go_mod_content:
                continue
            dependencies = extract_dependencies(go_mod_content, valid_vuln_set)
            repo_map[repo["html_url"]] = dependencies
    except Exception as e:
        save_backup("repo_map.json", repo_map)
        print(f"Crashed during step 2: {str(e)}")

    save_backup("repo_map.json", repo_map)

    # Step 4: Load updated map or compute commit hashes
    updated_map = load_backup("updated_map.json")
    if updated_map is None:
        updated_map = defaultdict(list)
    updated_map = update_with_commits(repo_map, updated_map)

    save_backup("updated_map.json", updated_map)
    # Step 5: detect vulnerabilities(result save is done in the function)
    vuln_matches = detect_vulnerabilities(repo_map)


if __name__ == "__main__":
    main()
