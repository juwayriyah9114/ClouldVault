from botocore.exceptions import ClientError
from flask import current_app


def get_s3_client():
    return current_app.extensions["s3_client"]


def ensure_bucket():
    client = get_s3_client()
    bucket = current_app.config["S3_BUCKET"]
    try:
        client.head_bucket(Bucket=bucket)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code not in {"404", "NoSuchBucket", "NotFound"}:
            raise
        create_bucket_args = {"Bucket": bucket}
        region = current_app.config["AWS_REGION"]
        if region != "us-east-1":
            create_bucket_args["CreateBucketConfiguration"] = {
                "LocationConstraint": region
            }
        client.create_bucket(**create_bucket_args)


def upload_ciphertext(object_key, ciphertext):
    ensure_bucket()
    get_s3_client().put_object(
        Bucket=current_app.config["S3_BUCKET"],
        Key=object_key,
        Body=ciphertext,
        ContentType="application/octet-stream",
    )


def download_ciphertext(object_key):
    response = get_s3_client().get_object(
        Bucket=current_app.config["S3_BUCKET"], Key=object_key
    )
    return response["Body"].read()


def delete_object(object_key):
    try:
        get_s3_client().delete_object(
            Bucket=current_app.config["S3_BUCKET"], Key=object_key
        )
    except ClientError as exc:
        error = exc.response.get("Error", {})
        status_code = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if error.get("Code") not in {"NoSuchKey", "404", "NotFound"} and status_code != 404:
            raise


def inspect_bucket_objects(preview_length=64):
    client = get_s3_client()
    bucket = current_app.config["S3_BUCKET"]
    objects = []
    paginator = client.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            response = client.get_object(
                Bucket=bucket,
                Key=item["Key"],
                Range=f"bytes=0-{preview_length - 1}",
            )
            preview = response["Body"].read()
            objects.append(
                {
                    "key": item["Key"],
                    "size": item["Size"],
                    "hex_preview": preview.hex(" "),
                    "text_preview": preview.decode("utf-8", errors="replace"),
                }
            )
    return objects
